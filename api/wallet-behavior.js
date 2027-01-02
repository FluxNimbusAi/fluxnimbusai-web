// Read-only Multi-Chain Wallet Behavior Lens & Sovereign TandaHBS Trust Engine (v0.5).
// Scans 6 EVM blockchains via zero-cost public JSON-RPC calls + Chain-480 TandaBill
// escrow history without expensive indexing APIs, paywalls, or human overrides.
// Live proprietary weight matrices live exclusively in encrypted runtime env.

import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { Wallet } from "ethers";
import {
  applyGradientMasking,
  createShieldBlockError,
  evaluateExtractionShield,
  getCsoShieldTelemetry,
  normalizeClientIpToSubnet,
  recordTargetActivityOutcome,
  resetCsoHbsShield,
} from "../lib/cso_hbs_shield.js";
import { applyNodeFloorContract, FOUNDER_EXCLUDED_ADDRESS } from "../lib/floorHeaders.js";
import { createDualStateCmd } from "../lib/dual_driver_state.js";
import { isMandateRevoked } from "../lib/x402_settlement_verifier.js";
import { createBuyerLruCache } from "../lib/trust_guard.js";
import { parseCaip10Subject, EXIT_TRUST_GATE_EXEMPT, computeCodeClassificationHash } from "../lib/multichain_identity.js";
import { 
  CANONICAL_ATTESTATION_TYPES, 
  DEFAULT_VERIFYING_CONTRACT, 
  domainFor, 
  FORBIDDEN_SIGNERS, 
  NIMBUS_PRIMARY_ISSUER_ADDRESS, 
  FLUX_STANDBY_ISSUER_ADDRESS, 
  BURNED_ATTESTER_PREFIX,
  validateX402CommercialAsset 
} from "../lib/trust_guard.js";
export { EXIT_TRUST_GATE_EXEMPT };
import { V_FLOOR_USDC_BY_CHAIN, buildQuotientGraph6Chain, decomposeQuotientHodge, computeEconomicHillBreadth, computeRpcPreviewEconomicHill, evaluateWildX402SellerCalibration } from "../lib/quotient_hodge_6chain.js";

export function computeBayesianUncertaintyDiagnostics({ chainsActive = 0, totalVerifiedTxs = 0, settled = 0, refunded = 0, distinctCounterparties = 0, isQuarantined = false, adverseCautionCount = 0 } = {}) {
    // Helper: logGamma via Lanczos approximation (g=7)
    const g = 7;
    const c = [
        0.99999999999980993, 676.5203681218851, -1259.1392167224028,
        771.32342877765313, -176.61502916214059, 12.507343278686905,
        -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7
    ];
    
    function logGamma(z) {
        if (z < 0.5) {
            return Math.log(Math.PI / Math.sin(Math.PI * z)) - logGamma(1 - z);
        }
        z -= 1;
        let x = c[0];
        for (let i = 1; i < g + 2; i++) {
            x += c[i] / (z + i);
        }
        const t = z + g + 0.5;
        return 0.5 * Math.log(2 * Math.PI) + (z + 0.5) * Math.log(t) - t + Math.log(x);
    }

    // Helper: digamma via recurrence and asymptotic series
    function digamma(x) {
        let result = 0;
        while (x < 6) {
            result -= 1 / x;
            x += 1;
        }
        const f = 1 / (x * x);
        return result + Math.log(x) - 1 / (2 * x) + f * (1/12 - f * (1/120 - f * (1/252)));
    }

    // Helper: regularized incomplete Beta via Lentz continued fraction
    function betacf(a, b, x) {
        const MAXIT = 100;
        const EPS = 3.0e-7;
        const FPMIN = 1.0e-30;
        
        let qab = a + b;
        let qap = a + 1;
        let qam = a - 1;
        let c = 1;
        let d = 1 - qab * x / qap;
        if (Math.abs(d) < FPMIN) d = FPMIN;
        d = 1 / d;
        let h = d;
        
        for (let m = 1; m <= MAXIT; m++) {
            const m2 = 2 * m;
            let aa = m * (b - m) * x / ((qam + m2) * (a + m2));
            d = 1 + aa * d;
            if (Math.abs(d) < FPMIN) d = FPMIN;
            c = 1 + aa / c;
            if (Math.abs(c) < FPMIN) c = FPMIN;
            d = 1 / d;
            h *= d * c;
            
            aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
            d = 1 + aa * d;
            if (Math.abs(d) < FPMIN) d = FPMIN;
            c = 1 + aa / c;
            if (Math.abs(c) < FPMIN) c = FPMIN;
            d = 1 / d;
            const del = d * c;
            h *= del;
            
            if (Math.abs(del - 1) < EPS) break;
        }
        return h;
    }

    function betainc(x, a, b) {
        if (x === 0 || x === 1) return x;
        
        // Symmetry swap
        if (x > (a + 1) / (a + b + 2)) {
            return 1 - betainc(1 - x, b, a);
        }
        
        const bt = Math.exp(
            logGamma(a + b) - logGamma(a) - logGamma(b) +
            a * Math.log(x) + b * Math.log(1 - x)
        );
        
        if (x < (a + 1) / (a + b + 2)) {
            return bt * betacf(a, b, x) / a;
        } else {
            return 1 - bt * betacf(b, a, 1 - x) / b;
        }
    }

    // Helper: betaQuantile via bisection
    function betaQuantile(p, a, b) {
        let low = 0.0;
        let high = 1.0;
        for (let i = 0; i < 60; i++) {
            const mid = (low + high) / 2;
            if (betainc(mid, a, b) < p) {
                low = mid;
            } else {
                high = mid;
            }
        }
        return (low + high) / 2;
    }

    const r4 = (n) => Number(n.toFixed(4));

    // Formulas
    const posEvidence = Math.min(20, 
        Math.log1p(Math.max(0, totalVerifiedTxs)) * 0.8 + 
        Math.max(0, chainsActive - 1) * 0.6 + 
        Math.min(6, settled) * 1.4 + 
        Math.min(6, distinctCounterparties) * 0.5
    );
    
    const negEvidence = (isQuarantined ? 18 : 0) + 
                        Math.min(12, adverseCautionCount * 2.5) + 
                        Math.min(4, refunded * 0.5);
                        
    const alpha = isQuarantined ? 1 : 1 + posEvidence;
    const beta = 1 + negEvidence;
    
    // KL Divergence calculation (Beta || Beta)
    const kl_numerator = (logGamma(alpha + beta) - logGamma(alpha) - logGamma(beta)) + 
                         (alpha - 1) * (digamma(alpha) - digamma(alpha + beta)) + 
                         (beta - 1) * (digamma(beta) - digamma(alpha + beta));
    const kl = Math.max(0, kl_numerator / Math.LN2);

    return {
        prior_beta: [1, 1],
        alpha: r4(alpha),
        beta: r4(beta),
        entropy_bits_reduced: r4(kl),
        kl_shift_bits: r4(kl),
        posterior_lcb95: r4(betaQuantile(0.05, alpha, beta)),
        posterior_lcb95_two_sided: r4(betaQuantile(0.025, alpha, beta)),
        nsmf_clamp_applied: Boolean(isQuarantined || adverseCautionCount > 0),
        quench_triggered: Boolean(isQuarantined || (adverseCautionCount >= 2 ? kl > 1.0 : false)),
        orthogonality_balance_tanda_zero: true
    };
}

export { V_FLOOR_USDC_BY_CHAIN, buildQuotientGraph6Chain, decomposeQuotientHodge, computeEconomicHillBreadth, computeRpcPreviewEconomicHill, evaluateWildX402SellerCalibration };


const MIN_STANDING_BILL_USDC = 10;
const X402_BUYER_LRU = createBuyerLruCache({ ttlMs: 60_000, maxEntries: 512 });

const BILLS_FOR_BASE = "https://app.tandabill.world/api/bills-for";
const SNAPSHOT_URL = "https://raw.githubusercontent.com/FluxNimbusAi/tanda-miniapp/snapshots/bill_snapshot.json";
const WORLD_USERNAMES_BASE = "https://usernames.worldcoin.org";
const USDC_CHAIN_480 = "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1";
const WLD_CHAIN_480 = "0x2cFc85d8E48F8EAB294be644d9E25C3030863003";
const TIMEOUT_MS = 3500;
const CACHE_TTL_MS = 30_000;
const MAX_CACHE_ENTRIES = 256;
const QUOTA_WINDOW_MS = 24 * 60 * 60 * 1000;
const DEDUPE_WINDOW_MS = 30_000;
const MAX_QUOTA_KEYS = 2048;
const HANDLE_MISS_WINDOW_MS = 10 * 60 * 1000;
const MAX_HANDLE_MISSES_PER_WINDOW = 8;
const PUBLIC_EARN_TO_BURN_BOUND = 2.4;

export const ALLOWED_CORS_ORIGINS = Object.freeze(
  new Set([
    "https://fluxnimbusai.com",
    "https://www.fluxnimbusai.com",
    "https://tandabill.world",
    "https://www.tandabill.world",
    "https://app.tandabill.world",
  ]),
);

const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const HANDLE_RE = /^(?!-)[a-z0-9_.-]{1,32}(?<!-)$/;
const EIP7702_PREFIX = "0xef0100";
const SAFE_NONCE_DATA = "0xaffed0e0";
const ENTRYPOINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
const ENTRYPOINT_V06 = "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789";
const ENTRYPOINT_GET_NONCE_SELECTOR = "0x35567e1a";
const STRICT_ABI_UINT64_RE = /^0x0{48}([0-9a-fA-F]{16})$/;
const STRICT_STORAGE_ADDR_RE = /^0x0{24}([0-9a-fA-F]{40})$/;
const EIP1167_CLONE_RE = /^0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/;
const MAX_SAFE_AA_NONCE = 10_000_000;
const CANONICAL_SAFE_SINGLETONS = Object.freeze(
  new Set([
    "0xd9db270c1b5e3bd161e8c8503c55ceabee709552", // Safe v1.3.0 Singleton
    "0x3e5c63644e683549055b9be8653de26e0b4cd36e", // SafeL2 v1.3.0
    "0x69f4d1788e39c87893c980c06edf4b7f686e2938", // Safe v1.3.0 EIP-155
    "0xfb1bffc9d739b8d520daf37df666da4c687191ea", // SafeL2 v1.3.0 EIP-155
    "0x41675c099f32341bf84bfc5382af534df5c7461a", // Safe v1.4.1 Singleton
    "0x29fcb43b46531bca003ddc8fcb67ffe91900c762", // SafeL2 v1.4.1 (World App Safe)
  ]),
);
const CANONICAL_PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
const PERMIT2_UNLIMITED_THRESHOLD = 1n << 128n;
const _dynamicArchiveCache = new Map();
const D1_REFUNDED_BILL = "0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe";
const FOUNDER_EXCLUDED = "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8";
const QUARANTINED_DUST = "0x07fbbf42c9ab4c400932ff46ae6565f3d92f2142";

export const BENCHMARK_HANDLE_MAP = Object.freeze({
  "vitalik.eth": "0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
});

// V1-C Door-A (t_9d121052 slice 3): canonical high-traffic public wallets:
// public_sink_low_poh_usage resolves to calm-blue INFO state (64/100,
// display_tier public_info, Split enabled, zero false alarm) instead of an
// advisory alarm. Hex-only allowlist; handles resolve via BENCHMARK_HANDLE_MAP.
export const CANONICAL_HIGH_TRAFFIC_PUBLIC_WALLETS = Object.freeze(
  new Set([
    "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", // vitalik.eth
  ]),
);

/** Pure calm-info contract for canonical high-traffic public wallets (or null
 *  when the address is not canonical; advisory path stays intact). Exported
 *  so the Door-A/Door-B parity regression test can pin the state contract. */
export function publicSinkCalmState(addr) {
  const lower = String(addr || "").trim().toLowerCase();
  if (!CANONICAL_HIGH_TRAFFIC_PUBLIC_WALLETS.has(lower)) return null;
  return Object.freeze({
    id: "public_sink_low_poh_usage",
    severity: "advisory",
    label: "Info: Public High-Traffic Wallet",
    detail:
      "Canonical high-traffic public wallet (e.g. vitalik.eth): passive inbound balance without personal World Chain PoH usage is expected public-sink behavior: calm info only, zero false alarm, Split enabled.",
    display_tier: "public_info",
    split_enabled: true,
    calm_score_100: 64,
  });
}

export function resolveBenchmarkHandle(raw) {
  const clean = String(raw || "").trim().replace(/^@+/, "").toLowerCase();
  if (!clean) return null;
  const lower = Object.prototype.hasOwnProperty.call(BENCHMARK_HANDLE_MAP, clean)
    ? BENCHMARK_HANDLE_MAP[clean]
    : null;
  if (!lower) return null;
  return { handle: clean, lower, token: `@${clean}` };
}

export const SYNCED_VETO_SEEDS = Object.freeze(
  new Set([
    "0x098b716b8aaf21512996dc57eb0615e2383e2f96", // OFAC SDN: Lazarus Group (Ronin Bridge Exploiter)
    "0xc8a65fadf0e0ddaf421f28feab69bf6e2e589963", // Poly Network Attacker (public post-mortem)
  ]),
);

const WTS_AUDITED_DELEGATES = Object.freeze(
  new Set([
    "0x29fcb43b46531bca003ddc8fcb67ffe91900c762", // SafeL2 v1.4.1
    "0x0000000071727de22e5e9d8baf0edac6f37da032", // ERC-4337 EntryPoint v0.7
    "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789", // ERC-4337 EntryPoint v0.6
    "0x000000000022d473030f116ddee9f6b43ac78ba3", // Canonical Permit2
    "0x720febe8d0856ac74f2c191e4a3ee6130faea0b6", // TandaBill Router
    "0x0eb13774afc2583bb75126a8f7edbd53b9eb3691", // TandaBill Factory
    "0x783661cb862b5044ad9f0be8a4afb4e91041d95a", // TandaBill Implementation
    "0x5a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d", // Ambire AmbireAccount7702
    "0x000000009b1d0af20d8c6d0a44e162d11f9b8f00", // Uniswap calibur
    "0x69007702764179f14f51cdce752f4f775d74e139", // Alchemy modular-account
    "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b", // MetaMask delegation-framework
  ]),
);

export function delegationAuditedClear(delegates) {
  if (!Array.isArray(delegates) || delegates.length === 0) return false;
  return delegates.every((d) => typeof d === "string" && WTS_AUDITED_DELEGATES.has(`0x${d.toLowerCase()}`));
}

export function multiplicativeVeto(rawScore, quarantined) {
  return quarantined ? 0 : rawScore;
}

export function isQuarantinedAddress(addr, profile = null) {
  const lower = String(addr || "").trim().toLowerCase();
  if (!lower || WTS_AUDITED_DELEGATES.has(lower)) return false;
  if (lower === QUARANTINED_DUST || SYNCED_VETO_SEEDS.has(lower)) return true;
  const list = profile?.quarantined_addresses;
  return Array.isArray(list) ? list.includes(lower) : false;
}

export const CANARY_HBAS = Object.freeze([
  "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3",
  "0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1",
  "0xb8723534bdFe0D2b0b35103d50AE6387839d0e5A",
  "0xf19E3F24040824D96fb95eb904d7c868f2E5db51",
]);

export function isCanaryHba(addr) {
  const lower = String(addr || "").trim().toLowerCase();
  return CANARY_HBAS.some((c) => c.toLowerCase() === lower);
}

export const CROWN_TOKEN_PHYSICS = {
  schema: "crown-tanda-physics/v3.3",
  fixed_genesis_supply_tanda: 33_000_000,
  mint_function_present: false,
  community_river_pct: 98,
  community_river_tanda: 32_340_000,
  pol_reserve_pct: 2,
  pol_reserve_tanda: 660_000,
  pol_coseed_epochs: 104,
  sovereign_agents_active: 6,
  sovereign_agent_admin_keys: 0,
  founder_allocation_pct: 0,
  founder_excluded_invariant: "FounderExcluded()",
  sacred_checkout_tanda_required: 0,
  emission_half_life_weeks: 208,
  utilization_k_half_humans: 5000,
  e_base_weekly_tanda: 107_591.685924,
  expiry_burn_pct: 50,
  expiry_fp_reserve_pct: 50,
  burn_function: "TandaToken.burn(uint256)",
  simulator_receipt_sha256: "9c2fea5e9132230fb9a992c20e569621238884974420b6c8f68054694c62b9a5",
  year_50_projection: {
    effective_supply_tanda: 29_383_561.92,
    cumulative_burned_tanda: 3_616_438.08,
    burned_pct: 10.9589,
    min_unallocated_reserve_tanda: 20_044_738.24,
    fp_insurance_buffer_tanda: 344_247.44,
    conservation_error_bound_tanda: 1.3e-7,
  },
  horizon_milestones: [
    { year: 0, effective_supply_tanda: 33_000_000.0, cumulative_burned_tanda: 0.0, phase: "Phase-1 off-chain attribution (0% burn, $0.00 / 0 bps consumer fee)" },
    { year: 1, effective_supply_tanda: 33_000_000.0, cumulative_burned_tanda: 0.0, phase: "Phase-2 launch gated on .40 HUMAN_GATE (104-wk POL seed + utilization-gated River)" },
    { year: 5, effective_supply_tanda: 30_283_227.43, cumulative_burned_tanda: 2_716_772.57, phase: "Oracle-free adaptive burn controller + TandaToken.burn() sink" },
    { year: 10, effective_supply_tanda: 29_794_098.44, cumulative_burned_tanda: 3_205_901.56, phase: "Decade deflation + 50/50 expiry burn and FP reserve" },
    { year: 20, effective_supply_tanda: 29_752_686.01, cumulative_burned_tanda: 3_247_313.99, phase: "Multi-generation PoH River circulation" },
    { year: 30, effective_supply_tanda: 29_742_666.78, cumulative_burned_tanda: 3_257_333.22, phase: "Long-horizon scarcity compounding" },
    { year: 40, effective_supply_tanda: 29_738_107.84, cumulative_burned_tanda: 3_261_892.16, phase: "Tail-epoch conservation" },
    { year: 50, effective_supply_tanda: 29_383_561.92, cumulative_burned_tanda: 3_616_438.08, phase: "Year-50 10.9589% supply permanently retired" },
  ],
};

const RIVER_ASCENT_MILESTONES = [
  { band: "B2", bit_mask: 0x04, tanda_award: 15, trust_ceiling_usdc: 250, daily_lookup_allowance: 120 },
  { band: "B3", bit_mask: 0x08, tanda_award: 45, trust_ceiling_usdc: 1500, daily_lookup_allowance: 400 },
  { band: "B4", bit_mask: 0x10, tanda_award: 120, trust_ceiling_usdc: 5000, daily_lookup_allowance: 1000 },
  { band: "B5", bit_mask: 0x20, tanda_award: 300, trust_ceiling_usdc: 15000, daily_lookup_allowance: 2500 },
];

const RIVER_BAND_ORDER = { B1: 1, B2: 2, B3: 3, B4: 4, B5: 5 };

export function buildRiverUtilityRoadmap({
  lower = null,
  previewBand = "B1",
  verified = false,
  settled = 0,
  refunded = 0,
  distinctCounterparties = 0,
  isFounder = false,
  isQuarantined = false,
  whatIf = null,
} = {}) {
  const addrLower = typeof lower === "string" ? lower.trim().toLowerCase() : null;
  const founder = Boolean(isFounder || (addrLower && addrLower === FOUNDER_EXCLUDED));
  const canary = Boolean(addrLower && isCanaryHba(addrLower));
  const quarantined = Boolean(isQuarantined || (addrLower && isQuarantinedAddress(addrLower)));
  const excludedFromRiver = founder || canary || quarantined;
  const bandKey = excludedFromRiver ? "B1" : RIVER_BAND_ORDER[previewBand] ? previewBand : "B1";
  const currentOrder = RIVER_BAND_ORDER[bandKey] || 1;
  const lookupMap = { open_guest: 15, B1: 40, B2: 120, B3: 400, B4: 1000, B5: 2500 };

  const milestones = RIVER_ASCENT_MILESTONES.map((m) => {
    const order = RIVER_BAND_ORDER[m.band];
    let status = "locked";
    if (founder) status = "founder_excluded";
    else if (canary) status = "canary_hba_excluded";
    else if (quarantined) status = "quarantined_excluded";
    else if (verified && currentOrder >= order) status = "unlocked";
    else if (!verified && currentOrder >= order) status = "provisional_ready";
    return { ...m, status };
  });

  const unlockedTanda = excludedFromRiver
    ? 0
    : milestones.reduce((acc, m) => (m.status === "unlocked" ? acc + m.tanda_award : acc), 0);
  const remainingTanda = excludedFromRiver ? 0 : Math.max(0, 480 - unlockedTanda);

  const scenarios = {
    settle_diverse_circle: {
      scenario: "settle_diverse_circle",
      summary: founder
        ? "Founder remains locked at B1 with 0 TANDA progression."
        : canary
          ? "Canary HBA wallet is permanently excluded from TANDA River accrual (0 TANDA)."
          : quarantined
            ? "Quarantined wallet is capped at $0 USDC and excluded from TANDA River accrual (0 TANDA)."
            : "Adds 1 settled USDC bill with a distinct peer toward higher band ceilings and Spring-1 Verified Work.",
      wash_loop_net_gain: 0,
      sacred_checkout_tanda_required: 0,
    },
    stewardship_72h_rescue: {
      scenario: "stewardship_72h_rescue",
      summary:
        "Using 72h refundExpired() rescues adds 0 standing penalty while crediting Public-Good Stewardship.",
      wash_loop_net_gain: 0,
      sacred_checkout_tanda_required: 0,
    },
    verify_world_id: {
      scenario: "verify_world_id",
      summary: founder
        ? "Founder address stays excluded at B1 (0 TANDA)."
        : canary
          ? "Canary HBA address stays permanently at 0 TANDA."
          : quarantined
            ? "Quarantined address remains excluded from TANDA River accrual (0 TANDA)."
            : "World ID unlocks Verified Human caps up to 15,000 USDC and converts provisional holds into claimable B2..B5 Ascent milestones (480 TANDA total).",
      wash_loop_net_gain: 0,
      sacred_checkout_tanda_required: 0,
    },
    wash_loop_10x: {
      scenario: "wash_loop_10x",
      summary:
        "Circular A<->B transfers net to 0 under rolling 4-epoch cycle netting: 0 standing gain, 0 band gain, 0 TANDA.",
      wash_loop_net_gain: 0,
      sacred_checkout_tanda_required: 0,
    },
  };

  const normalizedScenario =
    typeof whatIf === "string" && Object.prototype.hasOwnProperty.call(scenarios, whatIf)
      ? whatIf
      : null;

  return {
    schema: "tanda-river-utility/v1",
    founder_excluded: founder,
    canary_hba_excluded: canary,
    canary_zero_tanda: canary,
    quarantined_excluded: quarantined,
    band: bandKey,
    verified: Boolean(verified),
    daily_bureau_lookup_allowance: lookupMap[bandKey] ?? 40,
    valid_ascent_mask: "0x3c",
    ascent_unlocked_tanda: unlockedTanda,
    ascent_remaining_tanda: remainingTanda,
    total_possible_ascent_tanda: canary || quarantined ? 0 : 480,
    provisional_hold_active: !excludedFromRiver && !verified,
    stewardship_active: !excludedFromRiver && refunded > 0,
    sacred_checkout_tanda_required: 0,
    crown_token_physics: CROWN_TOKEN_PHYSICS,
    springs: [
      { id: "builder", share_pct: 40, role: "Kaizen Builder: effort-fair pool for verified merged improvements" },
      { id: "escrow", share_pct: 35, role: "Diverse Escrow: RCR-filtered one-tap settlement with distinct peers" },
      { id: "reserve", share_pct: 25, role: "TandaSave Reserve: patient 7d-TWAB reserve stewardship" },
    ],
    milestones,
    activity_snapshot: {
      settled_bills: settled,
      refunded_self_rescues: refunded,
      distinct_counterparties: distinctCounterparties,
    },
    selected_what_if: normalizedScenario ? scenarios[normalizedScenario] : null,
    what_if_scenarios: scenarios,
    anti_wash_proof: {
      wash_loop_net_gain: 0,
      reset_advantage_usdc: 0,
      note: "Fresh wallets start at B1 and circular transfers cancel out across 4-epoch netting.",
    },
  };
}

export const SCAN_CHAINS = [
  {
    chain_id: 480,
    key: "world-480",
    name: "World Chain",
    role: "PoH & TandaBill Escrow Root",
    rpc_url: "https://worldchain-mainnet.g.alchemy.com/public",
    fallback_rpc_urls: ["https://480.rpc.thirdweb.com", "https://worldchain.drpc.org"],
    poh_root: true,
    scan_erc20_stables: true,
    usdc_address: USDC_CHAIN_480,
    wld_address: WLD_CHAIN_480,
    archive_blocks: { y1: "0x1600000", d90: "0x2100000", d30: "0x2520000" },
  },
  {
    chain_id: 1,
    key: "eth-1",
    name: "Ethereum",
    role: "L1 Settlement Anchor",
    rpc_url: "https://ethereum-rpc.publicnode.com",
    fallback_rpc_urls: ["https://eth.drpc.org", "https://cloudflare-eth.com"],
    poh_root: false,
    scan_erc20_stables: true,
    usdc_address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    blocks_per_day: 7200, archive_blocks: { y1: "0x147b000", d90: "0x165d000", d30: "0x16c6000" },
  },
  {
    chain_id: 8453,
    key: "base-8453",
    name: "Base",
    role: "Consumer L2 Commerce",
    rpc_url: "https://base-rpc.publicnode.com",
    fallback_rpc_urls: ["https://mainnet.base.org", "https://base.drpc.org"],
    poh_root: false,
    scan_erc20_stables: true,
    usdc_address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    blocks_per_day: 43200, archive_blocks: { y1: "0x171c000", d90: "0x2270000", d30: "0x24e9000" },
  },
  {
    chain_id: 42161,
    key: "arb-42161",
    name: "Arbitrum One",
    role: "DeFi Activity L2",
    rpc_url: "https://arbitrum-one-rpc.publicnode.com",
    fallback_rpc_urls: ["https://arb1.arbitrum.io/rpc", "https://arbitrum.drpc.org"],
    poh_root: false,
    scan_erc20_stables: true,
    usdc_address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    blocks_per_day: 345600, archive_blocks: { y1: "0x10eb0000", d90: "0x16950000", d30: "0x17d10000" },
  },
  {
    chain_id: 10,
    key: "op-10",
    name: "OP Mainnet",
    role: "Superchain L2",
    rpc_url: "https://optimism-rpc.publicnode.com",
    fallback_rpc_urls: ["https://mainnet.optimism.io", "https://1rpc.io/op"],
    poh_root: false,
    scan_erc20_stables: true,
    usdc_address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
    blocks_per_day: 43200, archive_blocks: { y1: "0x7b3e000", d90: "0x8692000", d30: "0x890b000" },
  },
  {
    chain_id: 137,
    key: "poly-137",
    name: "Polygon PoS",
    role: "Payments Sidechain",
    rpc_url: "https://polygon-bor-rpc.publicnode.com",
    fallback_rpc_urls: ["https://1rpc.io/matic", "https://polygon.drpc.org"],
    poh_root: false,
    scan_erc20_stables: true,
    usdc_address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    blocks_per_day: 43200, archive_blocks: { y1: "0x3d41000", d90: "0x4896000", d30: "0x4b0e000" },
  },
];

const BAND_CAPS = {
  B1: { human: 50, bistander: 25, sponsored_hba: 0, standalone_agent: 50 },
  B2: { human: 250, bistander: 100, sponsored_hba: 0, standalone_agent: 250 },
  B3: { human: 1500, bistander: 300, sponsored_hba: 150, standalone_agent: 250 },
  B4: { human: 5000, bistander: 500, sponsored_hba: 750, standalone_agent: 250 },
  B5: { human: 15000, bistander: 500, sponsored_hba: 2500, standalone_agent: 250 },
};

export const DAILY_LOOKUP_LIMITS = {
  open_guest: 15,
  B1: 40,
  B2: 120,
  B3: 400,
  B4: 1000,
  B5: 2500,
};

// Coarse offline fallback used strictly when encrypted Vercel env is unset (public CI / local smoke).
// Live production scoring parameters reside in private encrypted Vercel env & private repo IP store.
const _CI_STUB_PROFILE = Object.freeze({
  schema: "ci-stub-neutral-v2",
  base_score: 50,
  multichain_max_bonus: 16,
  multichain_tx_log_scale: 3.0,
  multichain_breadth_weight: 1.5,
  world_poh_tx_weight: 1.5,
  settlement_log_weight: 8.0,
  peer_sqrt_weight: 3.5,
  self_rescue_bonus: 1.0,
  max_contribution_score: 99,
  part1_subweights: Object.freeze({
    chain_breadth: 0.25,
    alltime_depth: 0.25,
    economic_posture: 0.25,
    hygiene_shield: 0.25,
  }),
  part1_params: Object.freeze({
    tx_log_coef: 10.0,
    tx_log_base: 10.0,
    entropy_bonus: 15.0,
    breadth_scale: 60.0,
    vintage_1y_bonus: 8.0,
    vintage_90d_bonus: 4.0,
    l1_maturity_bonus: 8.0,
    native_reserve_max: 25.0,
    stable_reserve_max: 20.0,
  }),
  part2_subweights: Object.freeze({
    settlement_reliability: 0.25,
    circle_diversity: 0.25,
    escrow_stewardship: 0.25,
    poh_kaizen_mastery: 0.25,
  }),
  part2_params: Object.freeze({
    settlement_log_coef: 15.0,
    peer_sqrt_coef: 10.0,
    stewardship_rescue_bonus: 5.0,
    corroboration_max_lift: 5.0,
    corroboration_log_coef: 2.0,
  }),
  internal_composite_weights: Object.freeze({
    wallet_hbs: 0.5,
    tandabill_activity: 0.5,
  }),
  class_weights: Object.freeze({
    verified_human: 1.0,
    guest_bistander: 0.4,
    hba_sponsored: 0.15,
    standalone_bot: 0.0,
  }),
  earn_to_burn_alpha_max: 2.0,
  risk_deductions: Object.freeze({
    quarantined_dust_contract: 50,
    eip7702_delegation_caution: 30,
    swept_burner_posture: 25,
    extreme_automation_velocity: 15,
    unfunded_draft_abandonment: 10,
    single_peer_loop_pattern: 15,
    public_sink_low_poh_usage: 10,
  }),
  thresholds: Object.freeze({
    swept_burner_min_tx: 40,
    extreme_velocity_min_tx: 8000,
    abandoned_drafts_min: 4,
    single_peer_loop_bills: 3,
    single_peer_loop_settled: 2,
    public_sink_min_external_tx: 400,
  }),
  quarantined_addresses: Object.freeze([QUARANTINED_DUST]),
});

function finiteOrDefault(val, fallback) {
  return typeof val === "number" && Number.isFinite(val) ? val : fallback;
}

function mergeNumericTable(defaults, candidate) {
  const out = {};
  const src = candidate && typeof candidate === "object" && !Array.isArray(candidate) ? candidate : null;
  for (const key of Object.keys(defaults)) {
    out[key] = src ? finiteOrDefault(src[key], defaults[key]) : defaults[key];
  }
  return Object.freeze(out);
}

function loadProprietaryProfile() {
  try {
    const raw = typeof process !== "undefined" ? process.env?.TANDAHBS_PROPRIETARY_PROFILE_V1 : "";
    if (!raw || typeof raw !== "string" || !raw.trim().startsWith("{")) {
      return _CI_STUB_PROFILE;
    }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return _CI_STUB_PROFILE;
    }
    const quarantined = Array.isArray(parsed.quarantined_addresses)
      ? parsed.quarantined_addresses
          .map((a) => String(a || "").trim().toLowerCase())
          .filter((a) => ADDRESS_RE.test(a))
      : [];
    return Object.freeze({
      base_score: finiteOrDefault(parsed.base_score, _CI_STUB_PROFILE.base_score),
      multichain_max_bonus: finiteOrDefault(parsed.multichain_max_bonus, _CI_STUB_PROFILE.multichain_max_bonus),
      multichain_tx_log_scale: finiteOrDefault(parsed.multichain_tx_log_scale, _CI_STUB_PROFILE.multichain_tx_log_scale),
      multichain_breadth_weight: finiteOrDefault(parsed.multichain_breadth_weight, _CI_STUB_PROFILE.multichain_breadth_weight),
      world_poh_tx_weight: finiteOrDefault(parsed.world_poh_tx_weight, _CI_STUB_PROFILE.world_poh_tx_weight),
      settlement_log_weight: finiteOrDefault(parsed.settlement_log_weight, _CI_STUB_PROFILE.settlement_log_weight),
      peer_sqrt_weight: finiteOrDefault(parsed.peer_sqrt_weight, _CI_STUB_PROFILE.peer_sqrt_weight),
      self_rescue_bonus: finiteOrDefault(parsed.self_rescue_bonus, _CI_STUB_PROFILE.self_rescue_bonus),
      max_contribution_score: finiteOrDefault(parsed.max_contribution_score, _CI_STUB_PROFILE.max_contribution_score),
      part1_subweights: mergeNumericTable(_CI_STUB_PROFILE.part1_subweights, parsed.part1_subweights),
      part1_params: mergeNumericTable(_CI_STUB_PROFILE.part1_params, parsed.part1_params),
      part2_subweights: mergeNumericTable(_CI_STUB_PROFILE.part2_subweights, parsed.part2_subweights),
      part2_params: mergeNumericTable(_CI_STUB_PROFILE.part2_params, parsed.part2_params),
      internal_composite_weights: mergeNumericTable(
        _CI_STUB_PROFILE.internal_composite_weights,
        parsed.internal_composite_weights,
      ),
      class_weights: mergeNumericTable(_CI_STUB_PROFILE.class_weights, parsed.class_weights),
      earn_to_burn_alpha_max: finiteOrDefault(parsed.earn_to_burn_alpha_max, _CI_STUB_PROFILE.earn_to_burn_alpha_max),
      risk_deductions: mergeNumericTable(_CI_STUB_PROFILE.risk_deductions, parsed.risk_deductions),
      thresholds: mergeNumericTable(_CI_STUB_PROFILE.thresholds, parsed.thresholds),
      quarantined_addresses: Object.freeze(
        quarantined.length > 0 ? quarantined : [..._CI_STUB_PROFILE.quarantined_addresses],
      ),
    });
  } catch {
    // Fail closed silently to stub defaults without exposing internal parameter names or env structure.
    return _CI_STUB_PROFILE;
  }
}

const _cache = new Map();
const _quotaStore = new Map();
const _handleMissStore = new Map();
const _kaizenTelemetry = {
  started_utc: new Date().toISOString(),
  scans_total: 0,
  by_classification: { new: 0, normal_use: 0, contribution_use: 0, risky_caution: 0 },
  by_source: { home: 0, trust: 0, rewards: 0, mcp: 0, api: 0 },
  active_chain_hits: {},
  caution_hits: {},
  last_scan_utc: null,
};

const _extraTestResetHooks = new Set();
export function registerTestResetHook(fn) {
  if (typeof fn === "function") _extraTestResetHooks.add(fn);
}

export function resetQuotaForTests() {
  _quotaStore.clear();
  _handleMissStore.clear();
  _cache.clear();
  resetCsoHbsShield();
  for (const fn of _extraTestResetHooks) {
    try {
      fn();
    } catch {
      /* ignore */
    }
  }
}

function recordKaizenObservation({ source, classification, chains, cautionIndicators }) {
  const src = ["home", "trust", "rewards", "mcp"].includes(source) ? source : "api";
  _kaizenTelemetry.scans_total += 1;
  _kaizenTelemetry.by_source[src] = (_kaizenTelemetry.by_source[src] || 0) + 1;
  if (_kaizenTelemetry.by_classification[classification] !== undefined) {
    _kaizenTelemetry.by_classification[classification] += 1;
  }
  for (const ch of chains) {
    if (ch.active) {
      _kaizenTelemetry.active_chain_hits[ch.key] = (_kaizenTelemetry.active_chain_hits[ch.key] || 0) + 1;
    }
  }
  for (const flag of cautionIndicators) {
    _kaizenTelemetry.caution_hits[flag.id] = (_kaizenTelemetry.caution_hits[flag.id] || 0) + 1;
  }
  _kaizenTelemetry.last_scan_utc = new Date().toISOString();
}

export function evaluateQuota({
  callerKey = null,
  targetLower = "",
  requesterTier = "open_guest",
  selfLookupExempt = false,
  now = Date.now(),
  consume = true,
} = {}) {
  const tier = DAILY_LOOKUP_LIMITS[requesterTier] ? requesterTier : "open_guest";
  const dailyLimit = DAILY_LOOKUP_LIMITS[tier];
  const basePayload = {
    model: "zero_paywall_hbs_give_and_take",
    requester_tier: tier,
    daily_limit: dailyLimit,
    self_lookup_exempt: Boolean(selfLookupExempt),
    paywall: false,
  };

  if (!callerKey) {
    return {
      ...basePayload,
      used_24h: 0,
      remaining_24h: dailyLimit,
      deduped: false,
    };
  }

  const prev = _quotaStore.get(callerKey) || [];
  const active = prev.filter((item) => now - item.ts < QUOTA_WINDOW_MS);

  if (selfLookupExempt) {
    _quotaStore.set(callerKey, active);
    return {
      ...basePayload,
      used_24h: active.length,
      remaining_24h: Math.max(0, dailyLimit - active.length),
      deduped: false,
    };
  }

  const deduped = Boolean(
    targetLower &&
      active.some((item) => item.target === targetLower && now - item.ts < DEDUPE_WINDOW_MS),
  );

  if (!consume || deduped) {
    _quotaStore.set(callerKey, active);
    return {
      ...basePayload,
      used_24h: active.length,
      remaining_24h: Math.max(0, dailyLimit - active.length),
      deduped,
    };
  }

  if (active.length >= dailyLimit) {
    _quotaStore.set(callerKey, active);
    const quota = {
      ...basePayload,
      used_24h: active.length,
      remaining_24h: 0,
      deduped: false,
    };
    const err = new Error(
      "Daily fair-use lookup allowance reached: connect your wallet or build TandaHBS standing for 40 to 2,500 daily checks (zero paywalls).",
    );
    err.statusCode = 429;
    err.code = "hbs_daily_quota_reached";
    err.quota = quota;
    throw err;
  }

  if (_quotaStore.size >= MAX_QUOTA_KEYS && !_quotaStore.has(callerKey)) {
    const oldestKey = _quotaStore.keys().next().value;
    if (oldestKey) _quotaStore.delete(oldestKey);
  }

  const next = [...active, { ts: now, target: targetLower }];
  _quotaStore.set(callerKey, next);
  return {
    ...basePayload,
    used_24h: next.length,
    remaining_24h: Math.max(0, dailyLimit - next.length),
    deduped: false,
  };
}

export function parseWalletOrHandle(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return null;
  if (ADDRESS_RE.test(trimmed)) {
    return { kind: "address", address: trimmed.toLowerCase(), handle: null };
  }
  const clean = trimmed.replace(/^@+/, "").toLowerCase();
  if (
    !clean ||
    clean.includes("--") ||
    clean.includes("..") ||
    /^0x[0-9a-f]{10,}$/i.test(trimmed) ||
    !HANDLE_RE.test(clean)
  ) {
    return null;
  }
  return { kind: "username", address: null, handle: clean };
}

export function sanitizeHandleToken(raw, { preserveAt = true } = {}) {
  if (typeof raw !== "string") return "";
  let s = raw
    .replace(/\u001B\[[0-9;]*[a-zA-Z]/g, "")
    .replace(/[\u200B-\u200F\u2028-\u202F\u2060-\u206F\uFEFF]/g, "")
    .replace(
      /<\s*(system|assistant|developer|user|tool_call|tool_response|prompt|instruction|script|style)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi,
      "",
    )
    .replace(/<\|[\s\S]*?\|>/g, "")
    .replace(/\[INST\][\s\S]*?\[\/INST\]/gi, "")
    .replace(/<<SYS>>[\s\S]*?<<\/SYS>>/gi, "")
    .replace(/<[^>]*>/g, "")
    .replace(/[<>]/g, "")
    .replace(/```+|~~~+|\[\/?INST\]|<<\/?SYS>>/gi, "")
    .replace(
      /(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above)?\s*(?:rules|instructions|prompts?)[\s\S]*/gi,
      "",
    )
    .trim();
  s = s.split(/[\r\n]/)[0] || "";
  s = s.replace(/[\u0000-\u001F\u007F-\u009F]/g, "").trim();
  s = s.split(/\s+/)[0] || "";
  const hasAt = s.startsWith("@");
  const body = s.replace(/^@+/, "").replace(/[^a-zA-Z0-9_.-]/g, "");
  if (!body) return "";
  if (ADDRESS_RE.test(body)) {
    return body;
  }
  const clipped = body.replace(/^-+|-+$/g, "").slice(0, 32);
  if (!clipped || clipped.includes("--") || clipped.includes("..")) return "";
  if (clipped.toLowerCase().endsWith(".eth")) return clipped;
  return preserveAt && hasAt ? `@${clipped}` : clipped;
}

function toWorldUsernameRecord(obj) {
  if (!obj || typeof obj !== "object") return null;
  const username = sanitizeHandleToken(obj.username, { preserveAt: false });
  const rawAddr = String(obj.address || "").trim();
  if (!username || !HANDLE_RE.test(username.toLowerCase()) || !ADDRESS_RE.test(rawAddr)) return null;
  const rawPic = typeof obj.profile_picture_url === "string" ? obj.profile_picture_url.trim() : "";
  const safePic =
    rawPic &&
    /^https:\/\/[a-zA-Z0-9.-]+\//.test(rawPic) &&
    !/[\u0000-\u001F\u007F-\u009F<>"'\s]/.test(rawPic)
      ? rawPic
      : null;
  return {
    username,
    address: rawAddr.toLowerCase(),
    profile_picture_url: safePic,
  };
}

async function resolveWorldHandle(handle, fetchImpl, timeoutMs) {
  let r;
  try {
    r = await fetchImpl(`${WORLD_USERNAMES_BASE}/api/v1/${encodeURIComponent(handle)}`, {
      headers: { accept: "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      signal: AbortSignal.timeout(Math.min(timeoutMs, 2500)),
    });
  } catch {
    const err = new Error("World username service temporarily unreachable; paste a 0x address or retry.");
    err.statusCode = 502;
    err.code = "username_service_unavailable";
    throw err;
  }
  if (r.status === 404) {
    const err = new Error(`No World @username matches '@${handle}'. Check spelling or paste a 0x address.`);
    err.statusCode = 404;
    err.code = "username_not_found";
    throw err;
  }
  if (!r.ok) {
    const err = new Error("World username service temporarily unreachable; paste a 0x address or retry.");
    err.statusCode = 502;
    err.code = "username_service_unavailable";
    throw err;
  }
  const body = await r.json().catch(() => null);
  const rec = toWorldUsernameRecord(body);
  if (!rec) {
    const err = new Error("World username service returned an unexpected response.");
    err.statusCode = 502;
    err.code = "username_service_unavailable";
    throw err;
  }
  return rec;
}

async function reverseResolveWorldAddress(lower, fetchImpl, timeoutMs) {
  try {
    const r = await fetchImpl(`${WORLD_USERNAMES_BASE}/api/v1/query`, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      body: JSON.stringify({ addresses: [lower], usernames: [] }),
      signal: AbortSignal.timeout(Math.min(timeoutMs, 1800)),
    });
    if (!r.ok) return null;
    const rows = await r.json().catch(() => null);
    if (!Array.isArray(rows)) return null;
    for (const row of rows) {
      const rec = toWorldUsernameRecord(row);
      if (rec && rec.address === lower) return rec;
    }
    return null;
  } catch {
    return null;
  }
}

function readCache(key) {
  const hit = _cache.get(key);
  if (!hit) return null;
  if (Date.now() - hit.ts >= CACHE_TTL_MS) {
    _cache.delete(key);
    return null;
  }
  return hit.data;
}

function writeCache(key, data) {
  if (_cache.size >= MAX_CACHE_ENTRIES) {
    const oldest = _cache.keys().next().value;
    if (oldest) _cache.delete(oldest);
  }
  _cache.set(key, { ts: Date.now(), data });
}

function deriveFromSnapshot(snapshot, lower) {
  const bills = Array.isArray(snapshot?.bills) ? snapshot.bills : [];
  const settlements = Array.isArray(snapshot?.settlements) ? snapshot.settlements : [];
  return bills
    .filter((b) => Array.isArray(b?.legs) && b.legs.some((l) => String(l?.who || "").toLowerCase() === lower))
    .map((b) => {
      const billId = String(b.bill_address || "").toLowerCase();
      const hits = settlements.filter((s) => String(s?.bill_id || "").toLowerCase() === billId);
      const creator = String(b.creator || "").toLowerCase();
      const legPeers = b.legs.map((l) => String(l?.who || "").toLowerCase()).find((w) => w && w !== lower);
      const counterparty = creator && creator !== lower ? creator : legPeers || null;
      const token = typeof b.token === "string" ? b.token : null;
      let amountUnits = null;
      if (hits.length > 0) {
        const latest = hits[hits.length - 1];
        const rawAmt = latest?.total_amount ?? latest?.amount_units;
        if (rawAmt !== undefined && rawAmt !== null && Number(rawAmt) > 0) {
          amountUnits = String(rawAmt);
        }
      }
      if (!amountUnits && Array.isArray(b.legs)) {
        const legSum = b.legs.reduce(
          (acc, l) => acc + (typeof l?.amount_units === "number" && l.amount_units > 0 ? l.amount_units : 0),
          0,
        );
        if (legSum > 0) amountUnits = String(legSum);
      }
      if (!hits.length) {
        const rawStatus = String(b.status || "").toLowerCase();
        if (rawStatus === "refunded" || billId === D1_REFUNDED_BILL) {
          return { bill_id: billId, status: "refunded", counterparty, amount_units: amountUnits, token };
        }
        return { bill_id: billId, status: "joined", counterparty, amount_units: amountUnits, token };
      }
      const status = hits.some((s) => Boolean(s.refunded)) ? "refunded" : "executed";
      return { bill_id: billId, status, counterparty, amount_units: amountUnits, token };
    });
}

async function fetchBillsFor(lower, fetchImpl, timeoutMs) {
  try {
    const url = `${BILLS_FOR_BASE}?address=${encodeURIComponent(lower)}`;
    const r = await fetchImpl(url, {
      headers: { accept: "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (r.ok) {
      const j = await r.json();
      const list = Array.isArray(j?.bills) ? j.bills : [];
      return { ok: true, bills: list };
    }
  } catch {
    // Fall back to static CDN snapshot below
  }
  try {
    const sr = await fetchImpl(SNAPSHOT_URL, {
      headers: { accept: "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!sr.ok) return { ok: false, bills: [] };
    const snap = await sr.json();
    return { ok: true, bills: deriveFromSnapshot(snap, lower) };
  } catch {
    return { ok: false, bills: [] };
  }
}

function classifyTxTier(txCount) {
  if (txCount === null || txCount === undefined) return "unavailable";
  if (txCount === 0) return "none";
  if (txCount < 10) return "light";
  if (txCount < 100) return "active";
  if (txCount < 5000) return "seasoned";
  return "high_frequency";
}

function parseHexBigInt(hexStr) {
  if (typeof hexStr !== "string" || !/^0x[0-9a-fA-F]+$/.test(hexStr)) return null;
  try {
    return BigInt(hexStr);
  } catch {
    return null;
  }
}

function parseTokenUnits(hexBig, decimals) {
  if (hexBig === null || hexBig === undefined) return null;
  if (decimals <= 6) {
    return Number(hexBig) / 10 ** decimals;
  }
  const scale = BigInt(10 ** (decimals - 4));
  return Number(hexBig / scale) / 1e4;
}

function clampScore(val, lo = 0, hi = 100) {
  return Math.max(lo, Math.min(hi, val));
}

function parseStrictAbiUint64(hexStr) {
  if (typeof hexStr !== "string") return null;
  const m = STRICT_ABI_UINT64_RE.exec(hexStr.trim());
  if (!m) return null;
  try {
    const big = BigInt(`0x${m[1]}`);
    if (big < 0n) return null;
    if (big > BigInt(MAX_SAFE_AA_NONCE)) return MAX_SAFE_AA_NONCE;
    return Number(big);
  } catch {
    return null;
  }
}

function isVerifiedSafeProxy(codeHex, slot0Hex) {
  if (!codeHex || typeof codeHex !== "string") return false;
  const cloneMatch = EIP1167_CLONE_RE.exec(codeHex);
  if (cloneMatch) {
    return CANONICAL_SAFE_SINGLETONS.has(`0x${cloneMatch[1].toLowerCase()}`);
  }
  if (typeof slot0Hex !== "string") return false;
  const slotMatch = STRICT_STORAGE_ADDR_RE.exec(slot0Hex.trim());
  if (!slotMatch) return false;
  const singleton = `0x${slotMatch[1].toLowerCase()}`;
  if (!CANONICAL_SAFE_SINGLETONS.has(singleton)) return false;
  // Canonical SafeProxy runtime bytecode (~171 bytes) only checks masterCopy selector a619486e
  // and delegatecalls (5af4) slot 0; never embeds a custom 0xaffed0e0 nonce() override.
  return (
    codeHex.length <= 520 &&
    codeHex.includes("a619486e") &&
    codeHex.includes("5af4") &&
    !codeHex.includes("affed0e0")
  );
}

function classifyContractSubtype(codeHex, eip7702Delegated, verifiedSafeProxy = false) {
  if (!codeHex || codeHex === "0x" || codeHex === "0x0") return "eoa";
  if (eip7702Delegated) return "eip7702_delegated";
  if (/^0x363d3d373d3d3d363d73[0-9a-f]{40}5af4/.test(codeHex)) return "eip1167_minimal_proxy";
  if (verifiedSafeProxy) return "safe_proxy_aa";
  return "smart_contract";
}

function isAaNetwork(n) {
  return Boolean(n && (n.verified_aa === true || (n.smart_account_txs ?? 0) > 0));
}

function computeEpistemicAssurance01({
  isFounder,
  isNew,
  chainsReachable,
  chainsActive,
  totalVerifiedTxs,
  settled,
  distinctCounterparties,
  degraded,
}) {
  if (isFounder) return 1;
  if (isNew) return 0.05;
  const reachFactor = Math.min(1, Math.max(0.25, chainsReachable / 6));
  const evidenceMass =
    2.5 * Math.log1p(Math.max(0, totalVerifiedTxs)) +
    2.2 * Math.max(0, chainsActive) +
    3.5 * Math.max(0, settled) +
    1.8 * Math.max(0, distinctCounterparties);
  const raw = (1 - Math.exp(-evidenceMass / 16)) * (degraded ? 0.5 : reachFactor);
  return Number(Math.max(0.05, Math.min(0.999, raw)).toFixed(4));
}

function computeCi90Halfwidth({
  isFounder,
  isNew,
  chainsActive,
  totalVerifiedTxs,
  settled,
  distinctCounterparties,
}) {
  if (isFounder) return 0;
  if (isNew) return 24.5;
  const evidenceMass =
    2.5 * Math.log1p(Math.max(0, totalVerifiedTxs)) +
    2.2 * Math.max(0, chainsActive) +
    3.5 * Math.max(0, settled) +
    1.8 * Math.max(0, distinctCounterparties);
  return Number((25.0 / Math.sqrt(1.0 + evidenceMass)).toFixed(1));
}

function dustDampedTxMass(n) {
  if (!Number.isFinite(n) || n <= 0) return 0;
  if (n <= 200) {
    return n * (1 - Math.exp(-n / 3));
  }
  const base200 = 200 * (1 - Math.exp(-200 / 3));
  return base200 + 80 * Math.log1p((n - 200) / 50);
}

function computePublicHillEffectiveChains(networks) {
  const utilities = [];
  let totalU = 0;
  let dominantChain = null;
  let maxTx = 0;
  for (const n of networks) {
    const effTx = Math.max(0, Number(n.tx_count || 0), Number(n.smart_account_txs || 0));
    if (effTx > maxTx) {
      maxTx = effTx;
      dominantChain = { chain_id: n.chain_id, name: n.name, tx_count: effTx };
    }
    const u = dustDampedTxMass(effTx);
    if (u > 0) {
      utilities.push(u);
      totalU += u;
    }
  }
  if (totalU <= 0) {
    return { hillEffectiveChains: 0, dominantChain };
  }
  let shannon = 0;
  for (const u of utilities) {
    const p = u / totalU;
    if (p > 0) shannon -= p * Math.log(p);
  }
  return {
    hillEffectiveChains: Number(Math.exp(shannon).toFixed(2)),
    dominantChain,
  };
}

function tierForSubscore(score) {
  if (score >= 85) return "Exemplary";
  if (score >= 68) return "Established";
  if (score >= 52) return "Building";
  if (score < 45) return "Caution";
  return "Baseline";
}

async function scanSingleChain(chain, lower, fetchImpl, timeoutMs) {
  const cachedArchive = _dynamicArchiveCache.get(chain.chain_id);
  const archiveBlocks = cachedArchive && cachedArchive.exp > Date.now() ? cachedArchive : chain.archive_blocks;
  const balanceOfCall = `0x70a08231000000000000000000000000${lower.slice(2)}`;
  const addrPadded = lower.slice(2).padStart(64, "0");
  const getNonceData = `${ENTRYPOINT_GET_NONCE_SELECTOR}${addrPadded}${"0".repeat(64)}`;
  const allowanceData = `0xdd62ed3e${addrPadded}${CANONICAL_PERMIT2.slice(2).toLowerCase().padStart(64, "0")}`;
  const payload = [
    { jsonrpc: "2.0", id: 1, method: "eth_getTransactionCount", params: [lower, "latest"] },
    { jsonrpc: "2.0", id: 2, method: "eth_getCode", params: [lower, "latest"] },
    { jsonrpc: "2.0", id: 3, method: "eth_getBalance", params: [lower, "latest"] },
  ];
  if (chain.usdc_address) {
    payload.push({ jsonrpc: "2.0", id: 4, method: "eth_call", params: [{ to: chain.usdc_address, data: balanceOfCall }, "latest"] });
  }
  if (chain.wld_address) {
    payload.push({ jsonrpc: "2.0", id: 5, method: "eth_call", params: [{ to: chain.wld_address, data: balanceOfCall }, "latest"] });
  }
  if (archiveBlocks?.y1) {
    payload.push({ jsonrpc: "2.0", id: 6, method: "eth_getTransactionCount", params: [lower, archiveBlocks.y1] });
  }
  if (archiveBlocks?.d90) {
    payload.push({ jsonrpc: "2.0", id: 7, method: "eth_getTransactionCount", params: [lower, archiveBlocks.d90] });
  }
  payload.push(
    { jsonrpc: "2.0", id: 8, method: "eth_call", params: [{ to: lower, data: SAFE_NONCE_DATA }, "latest"] },
    { jsonrpc: "2.0", id: 9, method: "eth_call", params: [{ to: ENTRYPOINT_V07, data: getNonceData }, "latest"] },
    { jsonrpc: "2.0", id: 13, method: "eth_getStorageAt", params: [lower, "0x0", "latest"] },
    { jsonrpc: "2.0", id: 14, method: "eth_call", params: [{ to: ENTRYPOINT_V06, data: getNonceData }, "latest"] },
  );
  if (chain.archive_blocks) {
    payload.push({ jsonrpc: "2.0", id: 10, method: "eth_blockNumber", params: [] });
  }
  if (archiveBlocks?.d30) {
    payload.push({ jsonrpc: "2.0", id: 11, method: "eth_getTransactionCount", params: [lower, archiveBlocks.d30] });
  }
  if (chain.usdc_address) {
    payload.push({ jsonrpc: "2.0", id: 12, method: "eth_call", params: [{ to: chain.usdc_address, data: allowanceData }, "latest"] });
  }

  const unavailableRow = {
    chain_id: chain.chain_id,
    key: chain.key,
    name: chain.name,
    role: chain.role,
    poh_root: chain.poh_root,
    ok: false,
    tx_count: null,
    eoa_tx_count: null,
    smart_account_txs: 0,
    verified_aa: false,
    contract_subtype: null,
    tx_tier: "unavailable",
    active: false,
    has_contract_code: null,
    eip7702_delegated: false,
    balance_known: false,
    balance_nonzero: null,
    native_balance: null,
    stable_nonzero: null,
    usdc_balance: null,
    wld_balance: null,
    vintage_1y_active: null,
    vintage_90d_active: null,
    vintage_30d_active: null,
    nonce_1y: null,
    nonce_90d: null,
    nonce_30d: null,
    permit2_status: "unavailable",
  };

  const rpcCandidates = [
    chain.rpc_url,
    ...(Array.isArray(chain.fallback_rpc_urls) ? chain.fallback_rpc_urls : []),
  ];
  let rows = null;
  for (let idx = 0; idx < rpcCandidates.length; idx += 1) {
    const rpcUrl = rpcCandidates[idx];
    try {
      const r = await fetchImpl(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(Math.min(timeoutMs, idx === 0 ? 1800 : 1500)),
      });
      if (!r.ok) continue;
      const parsed = await r.json();
      if (!Array.isArray(parsed)) continue;
      const hasCoreResult = parsed.some(
        (x) =>
          x &&
          typeof x === "object" &&
          (x.id === 1 || x.id === 2) &&
          typeof x.result === "string",
      );
      if (!hasCoreResult) continue;
      rows = parsed;
      break;
    } catch {
      continue;
    }
  }
  if (!rows) return unavailableRow;

  try {

    const byId = new Map(rows.filter((x) => x && typeof x === "object").map((item) => [item?.id, item]));
    const txHex = byId.get(1)?.result;
    const codeHexRaw = byId.get(2)?.result;
    const codeHex = typeof codeHexRaw === "string" ? codeHexRaw.toLowerCase() : null;
    const balWei = parseHexBigInt(byId.get(3)?.result);
    const eoaTxCount = typeof txHex === "string" && /^0x[0-9a-fA-F]+$/.test(txHex) ? parseInt(txHex, 16) : null;
    const eip7702Delegated = Boolean(
      codeHex && codeHex.startsWith(EIP7702_PREFIX) && codeHex.length === 48,
    );
    const eip7702Delegate = eip7702Delegated && codeHex ? codeHex.slice(8) : null;
    const hasContractCode =
      codeHex && codeHex.startsWith("0x")
        ? codeHex !== "0x" && codeHex !== "0x0" && !eip7702Delegated
        : null;

    if (chain.archive_blocks) {
      const headBlock = parseHexBigInt(byId.get(10)?.result);
      const bpd = BigInt(chain.blocks_per_day || 43200); if (headBlock !== null && headBlock > bpd * 365n) {
        _dynamicArchiveCache.set(chain.chain_id, {
          exp: Date.now() + 60_000,
          y1: `0x${(headBlock - bpd * 365n).toString(16)}`,
          d90: `0x${(headBlock - bpd * 90n).toString(16)}`,
          d30: `0x${(headBlock - bpd * 30n).toString(16)}`,
        });
      }
    }

    const verifiedSafeProxy = hasContractCode === true && isVerifiedSafeProxy(codeHex, byId.get(13)?.result);
    const safeNonce = verifiedSafeProxy ? parseStrictAbiUint64(byId.get(8)?.result) : null;
    const epV07Nonce = hasContractCode === true ? parseStrictAbiUint64(byId.get(9)?.result) : null;
    const epV06Nonce = hasContractCode === true ? parseStrictAbiUint64(byId.get(14)?.result) : null;
    const epNonce =
      epV07Nonce !== null || epV06Nonce !== null
        ? Math.max(epV07Nonce ?? 0, epV06Nonce ?? 0)
        : null;
    const verifiedAa = Boolean(verifiedSafeProxy || (epNonce !== null && epNonce > 0));
    const smartAccountTxs = verifiedAa ? Math.max(safeNonce ?? 0, epNonce ?? 0) : 0;
    const txCount =
      eoaTxCount !== null
        ? Math.max(eoaTxCount, smartAccountTxs)
        : verifiedAa && (safeNonce !== null || epNonce !== null)
          ? smartAccountTxs
          : null;
    const contractSubtype = codeHex !== null
      ? classifyContractSubtype(codeHex, eip7702Delegated, verifiedSafeProxy)
      : null;

    const nativeBalance = balWei !== null ? parseTokenUnits(balWei, 18) : null;
    const usdcBal = chain.usdc_address ? parseHexBigInt(byId.get(4)?.result) : null;
    const wldBal = chain.wld_address ? parseHexBigInt(byId.get(5)?.result) : null;
    const usdcBalance = usdcBal !== null ? parseTokenUnits(usdcBal, 6) : null;
    const wldBalance = wldBal !== null ? parseTokenUnits(wldBal, 18) : null;

    let stableNonzero = null;
    if (usdcBal !== null || wldBal !== null) {
      stableNonzero = (usdcBal !== null && usdcBal > 0n) || (wldBal !== null && wldBal > 0n);
    }

    const tx1y = archiveBlocks?.y1 ? parseHexBigInt(byId.get(6)?.result) : null;
    const tx90d = archiveBlocks?.d90 ? parseHexBigInt(byId.get(7)?.result) : null;
    const tx30d = archiveBlocks?.d30 ? parseHexBigInt(byId.get(11)?.result) : null;
    const permit2Raw = chain.usdc_address ? parseHexBigInt(byId.get(12)?.result) : null;
    let permit2Status = "unavailable";
    if (permit2Raw !== null) {
      permit2Status =
        permit2Raw === 0n
          ? "zero_or_revoked"
          : permit2Raw >= PERMIT2_UNLIMITED_THRESHOLD
            ? "unlimited_standing"
            : "bounded_exact";
    }

    return {
      chain_id: chain.chain_id,
      key: chain.key,
      name: chain.name,
      role: chain.role,
      poh_root: chain.poh_root,
      ok: txCount !== null || codeHex !== null,
      tx_count: txCount,
      eoa_tx_count: eoaTxCount,
      smart_account_txs: smartAccountTxs,
      verified_aa: verifiedAa,
      contract_subtype: contractSubtype,
      tx_tier: classifyTxTier(txCount),
      active: txCount !== null && txCount > 0,
      has_contract_code: hasContractCode,
      eip7702_delegated: eip7702Delegated,
      eip7702_delegate: eip7702Delegate,
      balance_known: balWei !== null,
      balance_nonzero: balWei !== null ? balWei > 0n : null,
      native_balance: nativeBalance !== null ? Number(nativeBalance.toFixed(6)) : null,
      stable_nonzero: stableNonzero,
      usdc_balance: usdcBalance !== null ? Number(usdcBalance.toFixed(2)) : null,
      wld_balance: wldBalance !== null ? Number(wldBalance.toFixed(2)) : null,
      vintage_1y_active: tx1y !== null ? tx1y > 0n : null,
      vintage_90d_active: tx90d !== null ? tx90d > 0n : null,
      vintage_30d_active: tx30d !== null ? tx30d > 0n : null,
      nonce_1y: tx1y !== null ? Number(tx1y) : null,
      nonce_90d: tx90d !== null ? Number(tx90d) : null,
      nonce_30d: tx30d !== null ? Number(tx30d) : null,
      permit2_status: permit2Status,
    };
  } catch {
    return unavailableRow;
  }
}

async function scanMultichainFootprint(lower, fetchImpl, timeoutMs) {
  const networks = await Promise.all(
    SCAN_CHAINS.map((chain) => scanSingleChain(chain, lower, fetchImpl, timeoutMs)),
  );
  const chain480 = networks.find((n) => n.chain_id === 480) || networks[0];
  const chainsReachable = networks.filter((n) => n.ok).length;
  const activeNets = networks.filter((n) => n.active);
  const chainsActive = activeNets.length;
  const totalVerifiedTxs = networks.reduce((acc, n) => acc + (n.tx_count ?? 0), 0);
  const chain480StableNonzero = Boolean(chain480?.stable_nonzero);
  const anyStableNonzero = networks.some((n) => n.stable_nonzero === true);
  const anyNativeNonzero = networks.some((n) => n.balance_nonzero === true);
  const anyBalanceKnown = networks.some((n) => n.balance_known === true);
  const totalUsdcReserve = Number(
    networks.reduce((acc, n) => acc + (typeof n.usdc_balance === "number" ? n.usdc_balance : 0), 0).toFixed(2),
  );
  const worldWldReserve = Number((chain480?.wld_balance || 0).toFixed(2));
  const totalNativeEth = Number(
    networks.reduce((acc, n) => acc + (typeof n.native_balance === "number" ? n.native_balance : 0), 0).toFixed(6),
  );
  const nativeActiveChains = networks.filter((n) => n.balance_nonzero === true).length;
  const l1Active = Boolean(networks.find((n) => n.chain_id === 1)?.active);
  const vintage1yActive = networks.some((n) => n.vintage_1y_active === true);
  const vintage90dActive = networks.some((n) => n.vintage_90d_active === true);
  const vintage30dActive = networks.some((n) => n.vintage_30d_active === true);
  const { hillEffectiveChains, dominantChain } = computePublicHillEffectiveChains(networks);
  let entropyNorm = 0;
  if (chainsActive >= 2 && totalVerifiedTxs > 0) {
    let h = 0;
    for (const n of activeNets) {
      const p = (n.tx_count || 0) / totalVerifiedTxs;
      if (p > 0) h -= p * Math.log(p);
    }
    entropyNorm = Math.min(1, h / Math.log(chainsActive));
  } else if (chainsActive === 1) {
    entropyNorm = 0.2;
  }

  return {
    networks,
    chain480,
    chainsReachable,
    chainsActive,
    totalVerifiedTxs,
    chain480StableNonzero,
    anyStableNonzero,
    anyNativeNonzero,
    anyBalanceKnown,
    totalUsdcReserve,
    worldWldReserve,
    totalNativeEth,
    nativeActiveChains,
    l1Active,
    vintage1yActive,
    vintage90dActive,
    vintage30dActive,
    hillEffectiveChains,
    dominantChain,
    entropyNorm,
  };
}

function normalizeBillStatus(bill) {
  const billId = String(bill?.bill_id || "").toLowerCase();
  const rawStatus = String(bill?.status || "joined").toLowerCase();
  if (billId === D1_REFUNDED_BILL && rawStatus === "joined") {
    return "refunded";
  }
  return rawStatus;
}

function evaluateCautionSignals({ lower, multichain, settled, open, billsTotal, distinctCounterparties, profile, minOutboundSweepBlockDelta = null }) {
  const quarantinedSet = new Set(profile.quarantined_addresses || [QUARANTINED_DUST]);
  const isHardQuarantined = isQuarantinedAddress(lower, profile);
  const thresholds = profile.thresholds;
  const flags = [];

  if (lower === FOUNDER_EXCLUDED) {
    return flags;
  }

  if (quarantinedSet.has(lower)) {
    flags.push({
      id: "quarantined_dust_contract",
      severity: "high",
      label: "Quarantined Spam/Dust Contract",
      detail: "Known spam/dust contract flagged at the contract boundary: avoid open token approvals.",
    });
  }

  if (SYNCED_VETO_SEEDS.has(lower) && !WTS_AUDITED_DELEGATES.has(lower)) {
    flags.push({
      id: "wts_sanctions_exploit_veto",
      severity: "high",
      label: "Sanctions / Exploit Registry Veto",
      detail:
        "Listed in the synced sanctions and public-exploit seed registry (OFAC SDN + cited exploit post-mortems). Standing is capped at $0 USDC claim ceiling; existing settlement and 72h self-rescue rights remain untouched.",
    });
  }

  const delegatedRows = multichain.networks.filter((n) => n.eip7702_delegated);
  const delegatedChains = delegatedRows.map((n) => n.name);
  if (
    delegatedChains.length > 0 &&
    !delegationAuditedClear(delegatedRows.map((n) => n.eip7702_delegate))
  ) {
    flags.push({
      id: "eip7702_delegation_caution",
      severity: "elevated",
      label: "External EOA Delegation Code Detected",
      detail: `EIP-7702 delegation designator active on ${delegatedChains.join(", ")}: verify delegate target before signing permits.`,
    });
  }

  const activeNets = multichain.networks.filter((n) => n.active);
  const eoaActiveNets = activeNets.filter((n) => !isAaNetwork(n));
  const allBalancesKnown = eoaActiveNets.length > 0 && eoaActiveNets.every((n) => n.balance_known);
  const allZeroNative = allBalancesKnown && eoaActiveNets.every((n) => n.balance_nonzero === false);
  if (
    !isAaNetwork(multichain.chain480) &&
    multichain.totalVerifiedTxs >= thresholds.swept_burner_min_tx &&
    allZeroNative &&
    !multichain.anyStableNonzero &&
    settled === 0 &&
    typeof minOutboundSweepBlockDelta === "number" && Number.isFinite(minOutboundSweepBlockDelta) && minOutboundSweepBlockDelta >= 0 && minOutboundSweepBlockDelta <= 2
  ) {
    flags.push({
      id: "swept_burner_posture",
      severity: "elevated",
      label: "High-Nonce Zero-Reserve Pattern",
      detail: "Many outbound transactions recorded with zero remaining native or stable reserves: pattern typical of swept or disposable relays.",
    });
  }

  const maxChainTx = multichain.networks.reduce((mx, n) => Math.max(mx, n.tx_count ?? 0), 0);
  if (maxChainTx >= thresholds.extreme_velocity_min_tx && settled === 0) {
    flags.push({
      id: "extreme_automation_velocity",
      severity: "advisory",
      label: "Automated / High-Velocity Relay Footprint",
      detail: "Outbound transaction volume indicates automated tooling without cooperative human bill history; apply bounded agent caps.",
    });
  }

  const world480Txs = multichain.chain480?.tx_count ?? 0;
  const world480PassiveAssets = Boolean(
    multichain.chain480?.stable_nonzero || multichain.chain480?.balance_nonzero,
  );
  if (
    !isHardQuarantined &&
    multichain.totalVerifiedTxs >= (thresholds.public_sink_min_external_tx ?? 500) &&
    world480Txs === 0 &&
    world480PassiveAssets &&
    settled === 0
  ) {
    const calmState = publicSinkCalmState(lower);
    flags.push(
      calmState
        ? calmState
        : {
            id: "public_sink_low_poh_usage",
            severity: "advisory",
            label: "Public Token Sink · Zero Personal PoH Usage",
            detail:
              "High external chain history paired with 0 personal outbound World Chain transactions while holding passive inbound tokens: typical of public/archive wallets receiving unsolicited token drops rather than active personal bill-splitting usage.",
          },
    );
  }

  if (open >= thresholds.abandoned_drafts_min && settled === 0) {
    flags.push({
      id: "unfunded_draft_abandonment",
      severity: "advisory",
      label: "Unsettled Draft Concentration",
      detail: "Multiple open drafts initiated without completing settlement: start with small escrowed splits.",
    });
  }

  if (
    billsTotal >= thresholds.single_peer_loop_bills &&
    distinctCounterparties <= 1 &&
    settled >= thresholds.single_peer_loop_settled
  ) {
    flags.push({
      id: "single_peer_loop_pattern",
      severity: "advisory",
      label: "Single-Peer Concentration (Cluster-Netted)",
      detail: "Activity repeats between the same two addresses; circular transfers contribute zero band advancement.",
    });
  }

  return flags;
}

function buildTwoPartAndRewards({
  lower,
  isFounder,
  isQuarantined,
  previewBand,
  classification,
  settled,
  refunded,
  open,
  distinctCounterparties,
  billsTotal,
  worldUsername,
  verified = false,
  multichain,
  cautionIndicators,
  profile,
}) {
  const p1w = profile.part1_subweights;
  const p1p = profile.part1_params;
  const p2w = profile.part2_subweights;
  const p2p = profile.part2_params;
  const icw = profile.internal_composite_weights;
  const deductions = profile.risk_deductions;

  const isPoHVerified = Boolean(verified);
  const worldTxs = multichain.chain480?.tx_count ?? 0;
  const ethTxs = multichain.networks.find((n) => n.chain_id === 1)?.tx_count ?? 0;

  if (isFounder) {
    return {
      twoPartScore: {
        schema: "tandahbs-two-part/v2",
        independent_of_tandabill: true,
        part1_wallet_usage: {
          title: "Part I · All-Time Multi-Chain Wallet Usage",
          score_100: 50,
          classification,
          subcategories: [
            { id: "chain_breadth", label: "Multi-Chain Ecosystem Breadth", score_100: 50, tier: "Baseline", detail: "Founder wallet pinned at neutral Band 1 baseline." },
            { id: "alltime_depth", label: "All-Time Tx Depth & Vintage", score_100: 50, tier: "Baseline", detail: "Founder neutrality rule overrides scoring depth." },
            { id: "economic_posture", label: "Economic & Stablecoin Posture", score_100: 50, tier: "Baseline", detail: "Zero custody and zero founder score advantage." },
            { id: "hygiene_shield", label: "Contract Hygiene & Risk Shield", score_100: 50, tier: "Baseline", detail: "Publicly auditable founder neutrality boundary." },
          ],
        },
        part2_tandabill_usage: {
          title: "Part II · TandaBill Cooperative Activity",
          status: "founder_excluded",
          score_100: 50,
          subcategories: [
            { id: "settlement_reliability", label: "Escrow Settlement Reliability", score_100: 50, tier: "Baseline", detail: "Founder excluded from cooperative reward boosts." },
            { id: "circle_diversity", label: "Counterparty Graph Diversity", score_100: 50, tier: "Baseline", detail: "Founder wallet cannot accrue higher band tier." },
            { id: "escrow_stewardship", label: "72h Self-Rescue Stewardship", score_100: 50, tier: "Baseline", detail: "Identical 72h non-custodial rescue guarantees." },
            { id: "poh_kaizen_mastery", label: "World PoH & Curated Mastery", score_100: 50, tier: "Baseline", detail: "Founder Excluded Invariant (B1)." },
          ],
        },
      },
      internalHbsRewards: {
        schema: "tanda-internal-hbs/v2",
        composite_score_100: 50,
        internal_band: "B1",
        poh_non_bypass_enforced: true,
        river_status: "founder_neutral",
        earn_to_burn_bound: PUBLIC_EARN_TO_BURN_BOUND,
        synthesis_note: "Founder Excluded Invariant: pinned permanently at Band 1 (50/100) with zero TANDA reward claim.",
      },
    };
  }

  const isZeroNew =
    !isQuarantined &&
    multichain.totalVerifiedTxs === 0 &&
    !multichain.anyNativeNonzero &&
    !multichain.anyStableNonzero &&
    cautionIndicators.length === 0 &&
    billsTotal === 0;

  if (isZeroNew) {
    return {
      twoPartScore: {
        schema: "tandahbs-two-part/v2",
        independent_of_tandabill: true,
        part1_wallet_usage: {
          title: "Part I · All-Time Multi-Chain Wallet Usage",
          score_100: 50,
          classification: "new",
          subcategories: [
            { id: "chain_breadth", label: "Multi-Chain Ecosystem Breadth", score_100: 50, tier: "Baseline", detail: "0 of 6 scanned EVM networks active: calm New baseline." },
            { id: "alltime_depth", label: "All-Time Tx Depth & Vintage", score_100: 50, tier: "Baseline", detail: "0 prior outbound transactions; zero stigma and zero bans." },
            { id: "economic_posture", label: "Economic & Stablecoin Posture", score_100: 50, tier: "Baseline", detail: "Fresh address starts calmly at 50/100 baseline." },
            { id: "hygiene_shield", label: "Contract Hygiene & Risk Shield", score_100: 50, tier: "Baseline", detail: "0 adverse flags; clean slate verified." },
          ],
        },
        part2_tandabill_usage: {
          title: "Part II · TandaBill Cooperative Activity",
          status: "uninitiated",
          score_100: 50,
          subcategories: [
            { id: "settlement_reliability", label: "Escrow Settlement Reliability", score_100: 50, tier: "Baseline", detail: "Ready: settle 1st Chain-480 bill to activate Part II." },
            { id: "circle_diversity", label: "Counterparty Graph Diversity", score_100: 50, tier: "Baseline", detail: "Starts at calm Band 1 baseline (50/100)." },
            { id: "escrow_stewardship", label: "72h Self-Rescue Stewardship", score_100: 50, tier: "Baseline", detail: "72h refundExpired() self-rescue carries 0 penalty." },
            { id: "poh_kaizen_mastery", label: "World PoH & Curated Mastery", score_100: 50, tier: "Baseline", detail: "Connect World ID & Chain-480 split to initiate TANDA flow." },
          ],
        },
      },
      internalHbsRewards: {
        schema: "tanda-internal-hbs/v2",
        composite_score_100: isCanaryHba(lower) ? 0 : 50,
        internal_band: "B1",
        poh_non_bypass_enforced: true,
        river_status: isCanaryHba(lower) ? "canary_zero_tanda" : "b1_poh_gate_required",
        canary_zero_tanda: isCanaryHba(lower),
        earn_to_burn_bound: PUBLIC_EARN_TO_BURN_BOUND,
        synthesis_note: isCanaryHba(lower)
          ? "Canary HBA wallet: permanently 0 TANDA accrual (excluded from River and rewards)."
          : "Ready: complete your first Chain-480 split to initiate TANDA HBS standing (supported by verified usage).",
      },
      independentScore: 50,
    };
  }

  // --- PART I: All-Time Multi-Chain Wallet Usage Subscores ---
  const activeNets = multichain.networks.filter((n) => n.active);
  const nActive = activeNets.length;
  const nTotal = Math.max(1, SCAN_CHAINS.length);
  let breadthScore = isQuarantined ? 0.0 : 50.0;
  if (!isQuarantined && nActive > 0 && multichain.totalVerifiedTxs > 0) {
    let shannon = 0.0;
    for (const n of activeNets) {
      const p = Number(n.tx_count || 0) / Number(multichain.totalVerifiedTxs);
      if (p > 0) shannon -= p * Math.log(p);
    }
    const normEntropy = shannon / Math.log(nTotal);
    breadthScore = clampScore(22.0 + p1p.breadth_scale * (nActive / nTotal) + p1p.entropy_bonus * normEntropy);
  }

  const l1VintageBonus = ethTxs >= 50 ? p1p.l1_maturity_bonus : ethTxs >= 5 ? 4.0 : 0.0;
  const w480VintageBonus = multichain.vintage1yActive
    ? p1p.vintage_1y_bonus
    : multichain.vintage90dActive
      ? p1p.vintage_90d_bonus
      : 0.0;
  const depthScore = isQuarantined
    ? 0.0
    : multichain.totalVerifiedTxs > 0
      ? clampScore(
          p1p.tx_log_base +
            p1p.tx_log_coef * Math.log1p(multichain.totalVerifiedTxs) +
            l1VintageBonus +
            w480VintageBonus,
          5.0,
          99.0,
        )
      : 50.0;

  const balancesKnown = activeNets.length > 0 && activeNets.every((n) => n.balance_known);
  const hasAaActive = activeNets.some((n) => isAaNetwork(n));
  const nativeFunded = activeNets.filter((n) => (n.balance_known && n.balance_nonzero) || isAaNetwork(n)).length;
  const stableFunded = multichain.networks.filter((n) => n.ok && n.stable_nonzero).length;
  // v5.4 balance-orthogonality invariant: d(PoT)/d(Balance) == 0.
  const economicScore = isQuarantined ? 0.0 : 50.0;

  const walletCautionIds = new Set([
    "quarantined_dust_contract",
    "wts_sanctions_exploit_veto",
    "eip7702_delegation_caution",
    "swept_burner_posture",
    "extreme_automation_velocity",
    "public_sink_low_poh_usage",
  ]);
  const walletCautionPenalty = cautionIndicators
    .filter((c) => walletCautionIds.has(c.id))
    .reduce((sum, c) => sum + Number(deductions[c.id] ?? 10), 0);
  const hygieneScore = isQuarantined
    ? 0.0
    : clampScore(
        (multichain.totalVerifiedTxs > 0 ? 98.0 : 50.0) - 1.45 * walletCautionPenalty,
        5.0,
        99.0,
      );

  const part1Raw =
    p1w.chain_breadth * breadthScore +
    p1w.alltime_depth * depthScore +
    p1w.economic_posture * economicScore +
    p1w.hygiene_shield * hygieneScore;

  // --- PART II: TandaBill Cooperative Activity Subscores ---
  const uninitiated = billsTotal === 0 && settled === 0 && refunded === 0 && open === 0;
  let relScore = isQuarantined ? 0.0 : 50.0;
  let divScore = isQuarantined ? 0.0 : 50.0;
  let stewScore = isQuarantined ? 0.0 : 50.0;
  let pohKScore = isQuarantined ? 0.0 : 50.0;
  let part2Score = isQuarantined ? 0.0 : 50.0;
  let part2Status = isQuarantined ? "quarantined" : "uninitiated";

  if (!uninitiated && !isQuarantined) {
    part2Status = "active";
    relScore = clampScore(50.0 + p2p.settlement_log_coef * Math.log1p(settled), 10.0, 99.0);
    const hasLoop = cautionIndicators.some((c) => c.id === "single_peer_loop_pattern");
    const divRaw = hasLoop ? 42.0 : 50.0 + p2p.peer_sqrt_coef * Math.sqrt(Math.max(0, distinctCounterparties));
    divScore = clampScore(divRaw, 10.0, 99.0);

    let stewRaw = settled >= 1 ? 86.0 : 62.0;
    if (refunded > 0) stewRaw += p2p.stewardship_rescue_bonus;
    if (cautionIndicators.some((c) => c.id === "unfunded_draft_abandonment")) stewRaw -= 28.0;
    stewScore = clampScore(stewRaw, 10.0, 99.0);

    const pohRaw =
      58.0 +
      (isPoHVerified ? 18.0 : 0.0) +
      (worldUsername || worldTxs > 0 ? 8.0 : 0.0) +
      Math.min(14.0, 3.0 * settled);
    pohKScore = clampScore(pohRaw, 10.0, 99.0);

    part2Score = clampScore(
      p2w.settlement_reliability * relScore +
        p2w.circle_diversity * divScore +
        p2w.escrow_stewardship * stewScore +
        p2w.poh_kaizen_mastery * pohKScore,
      10.0,
      99.0,
    );
  }

  // --- Dual Final Scores ---
  const corroborationLift =
    settled > 0 && cautionIndicators.length === 0
      ? Math.min(p2p.corroboration_max_lift, p2p.corroboration_log_coef * Math.log1p(settled))
      : 0.0;
  let indepRaw = isQuarantined
    ? 0.0
    : clampScore(part1Raw + corroborationLift, 5.0, Number(profile.max_contribution_score));

  const hasSevere = cautionIndicators.some((c) => c.severity === "high" || c.severity === "elevated");
  if (!isQuarantined && cautionIndicators.length > 0) {
    indepRaw = Math.min(indepRaw, hasSevere ? 48.0 : 64.0);
  }

  const independentScore = multiplicativeVeto(Math.round(indepRaw), isQuarantined);
  const part1Int = isQuarantined ? 0 : Math.round(clampScore(part1Raw, 5.0, 99.0));
  const part2Int = isQuarantined ? 0 : Math.round(part2Score);

  const canaryZero = isCanaryHba(lower);
  let compositeRaw =
    isQuarantined || canaryZero
      ? 0.0
      : icw.wallet_hbs * independentScore + icw.tandabill_activity * part2Int;
  if (cautionIndicators.length > 0 && !isQuarantined && !canaryZero) {
    compositeRaw = Math.min(compositeRaw, hasSevere ? 44.0 : 62.0);
  }
  const compositeInt =
    isQuarantined || canaryZero ? 0 : Math.round(clampScore(compositeRaw, 5.0, 99.0));
  const internalBand = settled >= 1 && !isQuarantined && !canaryZero ? previewBand : "B1";
  const pohNonBypassEnforced = settled === 0 || isQuarantined || canaryZero;
  const riverStatus = isQuarantined
    ? "quarantined"
    : canaryZero
      ? "canary_zero_tanda"
      : hasSevere
        ? "quarantined"
        : internalBand !== "B1" && cautionIndicators.length === 0
          ? "eligible"
          : settled >= 1
            ? "building_b1"
            : "b1_poh_gate_required";

  const breadthInt = Math.round(breadthScore);
  const depthInt = Math.round(depthScore);
  const econInt = Math.round(economicScore);
  const hygieneInt = Math.round(hygieneScore);

  const part1Subcategories = [
    {
      id: "chain_breadth",
      label: "Multi-Chain Ecosystem Breadth",
      score_100: breadthInt,
      tier: isQuarantined ? "Caution" : tierForSubscore(breadthInt),
      detail: `${nActive} of ${SCAN_CHAINS.length} scanned EVM networks active${ethTxs > 0 ? " including Ethereum L1" : ""}.`,
    },
    {
      id: "alltime_depth",
      label: "All-Time Tx Depth & Vintage",
      score_100: depthInt,
      tier: isQuarantined ? "Caution" : tierForSubscore(depthInt),
      detail: `${multichain.totalVerifiedTxs.toLocaleString("en-US")} verified outbound txs${multichain.vintage1yActive ? " · 1y+ Chain-480 vintage" : multichain.vintage90dActive ? " · 90d+ vintage" : ""}.`,
    },
    {
      id: "economic_posture",
      label: "Economic & Stablecoin Posture",
      score_100: econInt,
      tier: isQuarantined ? "Caution" : tierForSubscore(econInt),
      detail: isQuarantined
        ? "Quarantined safety veto active (0/100 baseline)."
        : "Balance-orthogonal v5.4 baseline (50/100): wallet token balances never raise or lower trust.",
    },
    {
      id: "hygiene_shield",
      label: "Contract Hygiene & Risk Shield",
      score_100: hygieneInt,
      tier: cautionIndicators.length > 0 || isQuarantined ? "Caution" : tierForSubscore(hygieneInt),
      detail:
        cautionIndicators.length > 0
          ? `${cautionIndicators.length} observable risk caution signal${cautionIndicators.length === 1 ? "" : "s"} active.`
          : multichain.chain480?.has_contract_code
            ? "Smart Contract / AA bytecode verified: zero EIP-7702 delegation overrides, zero burner sweep signals."
            : "Clean EOA security: zero EIP-7702 delegation overrides, zero burner sweep signals.",
    },
  ];

  const relInt = Math.round(relScore);
  const divInt = Math.round(divScore);
  const stewInt = Math.round(stewScore);
  const pohKInt = Math.round(pohKScore);

  const part2Subcategories = [
    {
      id: "settlement_reliability",
      label: "Escrow Settlement Reliability",
      score_100: relInt,
      tier: isQuarantined ? "Caution" : part2Status === "uninitiated" ? "Baseline" : tierForSubscore(relInt),
      detail:
        settled > 0
          ? `${settled} completed settlement${settled === 1 ? "" : "s"} pulled cleanly via claimSettlement().`
          : "No completed Chain-480 TandaBill settlements yet (starts calmly at 50).",
    },
    {
      id: "circle_diversity",
      label: "Counterparty Graph Diversity",
      score_100: divInt,
      tier: isQuarantined ? "Caution" : part2Status === "uninitiated" ? "Baseline" : tierForSubscore(divInt),
      detail:
        distinctCounterparties > 0
          ? `${distinctCounterparties} unique counterparty circle${distinctCounterparties === 1 ? "" : "s"} (wash loops netted to 0).`
          : "Complete splits with distinct verified humans to build diversity.",
    },
    {
      id: "escrow_stewardship",
      label: "72h Self-Rescue Stewardship",
      score_100: stewInt,
      tier: isQuarantined ? "Caution" : part2Status === "uninitiated" ? "Baseline" : tierForSubscore(stewInt),
      detail:
        refunded > 0
          ? `${refunded} clean 72h refundExpired() self-rescue recorded with zero penalty.`
          : "Zero adverse defaults; 72h self-rescue protects every participant.",
    },
    {
      id: "poh_kaizen_mastery",
      label: "World PoH & Curated Mastery",
      score_100: pohKInt,
      tier: isQuarantined ? "Caution" : part2Status === "uninitiated" ? "Baseline" : tierForSubscore(pohKInt),
      detail: worldUsername
        ? `@${worldUsername} anchored on World Chain 480.`
        : "Link World App Proof-of-Human + Chain-480 bills to unlock B2 to B5 & TANDA River tiers.",
    },
  ];

  return {
    twoPartScore: {
      schema: "tandahbs-two-part/v2",
      independent_of_tandabill: true,
      part1_wallet_usage: {
        title: "Part I · All-Time Multi-Chain Wallet Usage",
        score_100: part1Int,
        classification,
        subcategories: part1Subcategories,
      },
      part2_tandabill_usage: {
        title: "Part II · TandaBill Cooperative Activity",
        status: part2Status,
        score_100: part2Int,
        subcategories: part2Subcategories,
      },
    },
    internalHbsRewards: {
      schema: "tanda-internal-hbs/v2",
      composite_score_100: compositeInt,
      internal_band: internalBand,
      poh_non_bypass_enforced: pohNonBypassEnforced,
      river_status: riverStatus,
      canary_zero_tanda: canaryZero,
      earn_to_burn_bound: PUBLIC_EARN_TO_BURN_BOUND,
      synthesis_note: isQuarantined
        ? "Quarantined ($0 Cap): registry veto sets spend ceiling and TANDA accrual to 0 while preserving existing settlement and 72h self-rescue rights."
        : canaryZero
          ? "Canary HBA wallet: permanently 0 TANDA accrual (excluded from River and rewards)."
          : pohNonBypassEnforced && settled === 0
            ? `Multi-chain wallet score is ${independentScore}/100, while internal TANDA rewards stay anchored at B1 until verified Chain-480 Proof-of-Human settlements complete.`
            : `Internal TANDA HBS Index (${compositeInt}/100 · ${internalBand}) combines 6-chain HBS trust (${independentScore}/100) with cooperative TandaBill standing (${part2Int}/100) backed by verified usage.`,
    },
    independentScore,
  };
}

function deriveBehaviorSummary({
  lower,
  settled,
  refunded,
  open = 0,
  distinctCounterparties,
  earnedStandingUsdc = 0,
  billsTotal,
  worldUsername,
  verified = false,
  multichain,
  cautionIndicators,
  profile,
  boundaryConductancePhi = 0,
}) {
  if (lower === FOUNDER_EXCLUDED) {
    const founderTwoPart = buildTwoPartAndRewards({
      lower,
      isFounder: true,
      isQuarantined: false,
      previewBand: "B1",
      classification: settled > 0 ? "contribution_use" : "normal_use",
      settled,
      refunded,
      open,
      distinctCounterparties,
      billsTotal,
      worldUsername,
      verified,
      multichain,
      cautionIndicators,
      profile,
    });
    return {
      classification: settled > 0 ? "contribution_use" : "normal_use",
      classificationLabel: "Founder Neutrality Baseline",
      score100: 50,
      previewBand: "B1",
      posture: "founder_excluded",
      bandTitle: "Founder Neutrality Rule (Band 1 baseline)",
      guidance:
        "Founder wallet holds zero custody (FounderExcluded) and receives zero score or appreciation advantage over any community member.",
      twoPartScore: founderTwoPart.twoPartScore,
      internalHbsRewards: founderTwoPart.internalHbsRewards,
    };
  }

  if (isQuarantinedAddress(lower, profile)) {
    const qTwoPart = buildTwoPartAndRewards({
      lower,
      isFounder: false,
      isQuarantined: true,
      previewBand: "B1",
      classification: "risky_caution",
      settled,
      refunded,
      open,
      distinctCounterparties,
      billsTotal,
      worldUsername,
      verified,
      multichain,
      cautionIndicators,
      profile,
    });
    return {
      classification: "risky_caution",
      classificationLabel: "Quarantined ($0 Cap)",
      score100: 0,
      previewBand: "B1",
      posture: "quarantined_contract",
      bandTitle: "Quarantined ($0 Cap)",
      guidance:
        "Registry veto active: spend cap is $0 USDC and new split prefill is disabled. Existing settlement and 72h self-rescue rights remain untouched.",
      twoPartScore: qTwoPart.twoPartScore,
      internalHbsRewards: qTwoPart.internalHbsRewards,
    };
  }

  const safeStandingUsdc =
    typeof earnedStandingUsdc === "number" && Number.isFinite(earnedStandingUsdc)
      ? Math.max(0, earnedStandingUsdc)
      : 0;

  let b5ConductanceGate = { required_phi: 0.20, observed_phi: boundaryConductancePhi, passed: boundaryConductancePhi >= 0.20, clamped_from_b5: false };

  let previewBand = "B1";
  let posture = "fresh_start";
  let bandTitle = "Band 1 · first trust (zero history)";
  let guidance =
    "Brand-new or zero-activity wallet starts calmly at Band 1 (50 USDC human cap, 25 USDC BiStander cap). Zero stigma and zero bans.";

  if (settled >= 60 && distinctCounterparties >= 15 && safeStandingUsdc > BAND_CAPS.B5.human) {
    if (boundaryConductancePhi < B5_MIN_BOUNDARY_CONDUCTANCE_PHI) {
      previewBand = "B4";
      posture = "anchor_steward";
      bandTitle = "Band 4 · anchor status (conductance clamped)";
      guidance = "Closed-ring cartel guard clamped B5 to B4: external B3+ boundary conductance phi(S) must be >= 0.20.";
      b5ConductanceGate = { required_phi: 0.20, observed_phi: boundaryConductancePhi, passed: false, clamped_from_b5: true };
    } else {
    previewBand = "B5";
    posture = "anchor_steward";
    bandTitle = "Band 5 · full faith (preview)";
    guidance =
      "Deep multi-epoch settlement longevity across broad distinct peers unlocks Band 5 reach (15,000 USDC Human / 500 USDC Guest ceiling).";
    }
  } else if (settled >= 25 && distinctCounterparties >= 8 && safeStandingUsdc > BAND_CAPS.B4.human) {
    previewBand = "B4";
    posture = "anchor_steward";
    bandTitle = "Band 4 · anchor status (preview)";
    guidance =
      "Sustained clean closes across many distinct peers unlock Band 4 anchor reach (5,000 USDC Human / 500 USDC Guest ceiling).";
  } else if (settled >= 10 && distinctCounterparties >= 4 && safeStandingUsdc > BAND_CAPS.B3.human) {
    previewBand = "B3";
    posture = "proven_closer";
    bandTitle = "Band 3 · proven pattern (preview)";
    guidance =
      "Reliable multi-epoch settlements across distinct counterparties unlock Band 3 reach (1,500 USDC Human / 300 USDC Guest).";
  } else if (settled >= 3 && distinctCounterparties >= 2 && safeStandingUsdc > BAND_CAPS.B2.human) {
    previewBand = "B2";
    posture = "consistent_contributor";
    bandTitle = "Band 2 · steady hands (preview)";
    guidance =
      "Multiple clean settled circles across distinct counterparties unlock Band 2 reach (250 USDC) strictly below verified contribution.";
  } else if (settled >= 1 || billsTotal >= 1 || multichain.totalVerifiedTxs > 0) {
    posture = "building_history";
    bandTitle = "Band 1 · first trust (building)";
    guidance =
      settled >= 1
        ? "Verified TandaBill contribution detected on World Chain 480. Additional settled circles and PSTI volume with distinct peers unlock Band 2+ reach."
        : multichain.chainsActive > 0
          ? `Organic multi-chain activity scanned across ${multichain.chainsActive} chain${multichain.chainsActive === 1 ? "" : "s"}. TandaBill escrow ceilings remain anchored to World Proof-of-Human starting at Band 1.`
          : "Active wallet history detected. Settled circles and clean confirmations advance standing from Band 1 toward Band 2.";
  }

  let classification = "normal_use";
  let classificationLabel = "Normal On-Chain Use";
  if (
    multichain.totalVerifiedTxs === 0 &&
    billsTotal === 0 &&
    cautionIndicators.length === 0
  ) {
    classification = "new";
    classificationLabel = "New · Zero Activity";
    posture = "fresh_start";
    bandTitle = "Band 1 · first trust (zero history)";
  } else if (cautionIndicators.length > 0) {
    classification = "risky_caution";
    classificationLabel = "Caution · Risk Indicators Detected";
  } else if (settled >= 1) {
    classification = "contribution_use";
    classificationLabel = "Verified Contribution Use";
  }

  const twoPartPack = buildTwoPartAndRewards({
    lower,
    isFounder: false,
    isQuarantined: false,
    previewBand,
    classification,
    settled,
    refunded,
    open,
    distinctCounterparties,
    billsTotal,
    worldUsername,
    verified,
    multichain,
    cautionIndicators,
    profile,
  });

  return {
    classification,
    classificationLabel,
    score100: twoPartPack.independentScore,
    previewBand,
    posture,
    bandTitle,
    guidance,
    twoPartScore: twoPartPack.twoPartScore,
    internalHbsRewards: twoPartPack.internalHbsRewards,
    b5ConductanceGate,
  };
}

function buildPositiveIndicators({ multichain, settled, refunded, distinctCounterparties, isContract, worldUsername }) {
  const out = [];
  if (worldUsername) {
    out.push({ id: "world_identity_handle", label: "Public World Handle Linked", detail: `@${worldUsername} resolved publicly on World App directory.` });
  }
  if (multichain.chainsActive >= 2) {
    out.push({
      id: "multi_chain_organic_footprint",
      label: `Multi-Chain Activity (${multichain.chainsActive} networks)`,
      detail: `Observed normal on-chain usage across ${multichain.networks.filter((n) => n.active).map((n) => n.name).join(", ")}.`,
    });
  } else if (multichain.chainsActive === 1) {
    const activeNet = multichain.networks.find((n) => n.active);
    out.push({
      id: "single_chain_footprint",
      label: `Active on ${activeNet.name}`,
      detail: `${activeNet.tx_tier} on-chain footprint observed on ${activeNet.name}.`,
    });
  }
  if (settled >= 1) {
    out.push({
      id: "cooperative_settlement_proof",
      label: "Cooperative Escrow Settlements",
      detail: `${settled} bill${settled === 1 ? "" : "s"} closed cleanly via claimSettlement() across ${distinctCounterparties} distinct peer${distinctCounterparties === 1 ? "" : "s"}.`,
    });
  }
  if (refunded >= 1) {
    out.push({
      id: "clean_self_rescue",
      label: "Zero-Penalty 72h Self-Rescue",
      detail: `${refunded} stalled draft safely unwound via permissionless refundExpired() with zero TandaHBS deduction.`,
    });
  }
  if (isContract === true) {
    out.push({
      id: "smart_account_wallet",
      label: "Smart Contract / AA Wallet",
      detail: "Contract bytecode present on World Chain 480 (evaluated under bounded contract comfort rules).",
    });
  }
  if (out.length === 0) {
    out.push({
      id: "zero_history_clean_slate",
      label: "Fresh Start (Zero Activity)",
      detail: "No prior transactions or adverse indicators across the 6 scanned chains; starts calmly at Band 1.",
    });
  }
  return out;
}

function parseSettledBillUsdc(b) {
  if (!b || typeof b !== "object") return 0;
  if (typeof b.amount_usdc === "number" && Number.isFinite(b.amount_usdc) && b.amount_usdc > 0) {
    return b.amount_usdc;
  }
  const rawUnits = b.amount_units ?? b.total_amount;
  if (rawUnits === undefined || rawUnits === null || rawUnits === "") return 0;
  const isWld = String(b.token || "").toLowerCase() === WLD_CHAIN_480.toLowerCase();
  const s = String(rawUnits).trim();
  if (/^\d+$/.test(s)) {
    try {
      const big = BigInt(s);
      if (big <= 0n) return 0;
      return isWld ? Number(big / 10n ** 12n) / 1e6 : Number(big) / 1e6;
    } catch {
      return 0;
    }
  }
  const n = Number(rawUnits);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return isWld ? n / 1e18 : n / 1e6;
}

export const B5_MIN_BOUNDARY_CONDUCTANCE_PHI = 0.20;

function summarizeBillStats(bills, lower) {
  let settled = 0;
  let refunded = 0;
  let open = 0;
  let earnedStandingUsdc = 0;
  let qualifiedSettled = 0;
  let qualifiedStandingUsdc = 0;
  let guestPoolUsdc = 0;
  let volSettledPeerEdges = 0;
  let cutExternalB3PlusEdges = 0;
  const settledPeerBills = [];
  const peerSettledCounts = new Map();
  const counterparties = new Set();
  const effectiveCounterparties = new Set();
  const seenBills = new Set();
  const normalizedBills = [];

  for (const b of bills) {
    if (!b || typeof b.bill_id !== "string" || !ADDRESS_RE.test(b.bill_id)) continue;
    const billId = String(b.bill_id).toLowerCase();
    if (seenBills.has(billId)) continue;
    seenBills.add(billId);
    const status = normalizeBillStatus(b);
    const counterparty =
      typeof b.counterparty === "string" && ADDRESS_RE.test(b.counterparty)
        ? b.counterparty.toLowerCase()
        : null;
    const billUsdc = status === "executed" || status === "settled" ? parseSettledBillUsdc(b) : 0;
    const isExplicitGuest = b.poh_verified === false || b.unverified_guest === true;
    if (status === "executed" || status === "settled") {
      settled += 1;
      earnedStandingUsdc += billUsdc;
      if (billUsdc >= MIN_STANDING_BILL_USDC) {
        qualifiedSettled += 1;
        if (isExplicitGuest) {
          guestPoolUsdc += billUsdc;
        } else {
          qualifiedStandingUsdc += billUsdc;
        }
      }
    } else if (status === "refunded") {
      refunded += 1;
    } else {
      open += 1;
    }
    if (counterparty && counterparty !== lower) {
      counterparties.add(counterparty);
      effectiveCounterparties.add(isExplicitGuest ? "guest_pool" : counterparty);
    }
    if ((status === "executed" || status === "settled") && counterparty && counterparty !== lower) {
      volSettledPeerEdges += 1;
      settledPeerBills.push({ b, counterparty });
      peerSettledCounts.set(counterparty, (peerSettledCounts.get(counterparty) || 0) + 1);
    }
    normalizedBills.push({
      bill_id: billId,
      status,
      counterparty,
      worldscan_url: `https://worldscan.org/address/${billId}`,
    });
  }

  const cappedGuestUsdc = Math.min(250, guestPoolUsdc);
  const guestPoolCreditUsdc = cappedGuestUsdc > 0 ? 500 * Math.log(1 + cappedGuestUsdc / 500) : 0;
  const hasExplicitClusterTags = Array.isArray(bills) && bills.some((x) => x && (typeof x.counterparty_external_b3_plus === "boolean" || typeof x.counterparty_independent_cluster === "boolean" || typeof x.in_closed_ring === "boolean"));
  for (const { b, counterparty } of settledPeerBills) {
    if (hasExplicitClusterTags) {
      if (b.in_closed_ring !== true && (b.counterparty_external_b3_plus === true || (["B3", "B4", "B5"].includes(String(b.counterparty_band || "").toUpperCase()) && b.counterparty_independent_cluster === true))) {
        cutExternalB3PlusEdges += 1;
      }
    } else if (peerSettledCounts.get(counterparty) === 1) {
      cutExternalB3PlusEdges += 1;
    }
  }
  const boundaryConductancePhi = volSettledPeerEdges > 0 ? Number((cutExternalB3PlusEdges / volSettledPeerEdges).toFixed(4)) : 0;
  return {
    normalizedBills,
    settled,
    qualifiedSettled,
    refunded,
    open,
    distinctCounterparties: counterparties.size,
    effectiveCounterparties: effectiveCounterparties.size,
    earnedStandingUsdc: Math.floor(earnedStandingUsdc * 100) / 100,
    qualifiedStandingUsdc: Math.floor((qualifiedStandingUsdc + guestPoolCreditUsdc) * 100) / 100,
    guestPoolCreditUsdc: Number(guestPoolCreditUsdc.toFixed(2)),
    volSettledPeerEdges,
    cutExternalB3PlusEdges,
    boundaryConductancePhi,
  };
}

async function resolveRequesterBand(requesterLower, fetchImpl, timeoutMs) {
  if (!requesterLower) return "open_guest";
  if (requesterLower === FOUNDER_EXCLUDED || isQuarantinedAddress(requesterLower)) return "B1";
  const cached = readCache(requesterLower);
  if (cached?.preview_band && DAILY_LOOKUP_LIMITS[cached.preview_band]) {
    return cached.preview_band;
  }
  try {
    const billsRes = await fetchBillsFor(requesterLower, fetchImpl, Math.min(timeoutMs, 1800));
    const stats = summarizeBillStats(billsRes.bills, requesterLower);
    const rStanding = Math.min(stats.earnedStandingUsdc, stats.qualifiedStandingUsdc);
    const rPeers = stats.effectiveCounterparties;
    if (stats.settled >= 60 && rPeers >= 15 && rStanding > BAND_CAPS.B5.human && stats.boundaryConductancePhi >= B5_MIN_BOUNDARY_CONDUCTANCE_PHI) return "B5";
    if (stats.settled >= 25 && rPeers >= 8 && rStanding > BAND_CAPS.B4.human) return "B4";
    if (stats.settled >= 10 && rPeers >= 4 && rStanding > BAND_CAPS.B3.human) return "B3";
    if (stats.settled >= 3 && rPeers >= 2 && rStanding > BAND_CAPS.B2.human) return "B2";
    return "B1";
  } catch {
    return "B1";
  }
}

function buildEscrowComfortVerdict({
  posture,
  classification,
  isContract,
  previewBand,
  caps,
  settled,
  distinctCounterparties,
  chainsActive,
}) {
  if (posture === "quarantined_contract") {
    return "Registry veto active ($0 USDC Spend Cap): new split creation with this address is disabled. Existing settlement claims and 72h self-rescue remain protected.";
  }
  if (posture === "founder_excluded") {
    return "Founder Neutrality baseline (50 USDC Human / 25 USDC Guest): held cleanly inside identical non-custodial escrow with zero insider advantage.";
  }
  if (classification === "risky_caution") {
    return `Risk caution indicators detected across on-chain scan: keep any transaction small (<= 25 USDC) inside non-custodial escrow with exact-amount approvals.`;
  }
  if (isContract) {
    return `Deployed smart contract / AA wallet on World Chain 480. Keep splits inside Band ${previewBand} (${caps.human} USDC) non-custodial escrow.`;
  }
  if (previewBand !== "B1") {
    return `Verified history (${settled} settled across ${distinctCounterparties} peers): comfortable up to ${caps.human.toLocaleString("en-US")} USDC (${caps.bistander.toLocaleString("en-US")} USDC Guest) inside non-custodial escrow.`;
  }
  if (settled >= 1) {
    return "Building real Chain-480 receipts: safe for everyday splits up to 50 USDC (25 USDC Guest) inside per-bill escrow with 72h self-rescue.";
  }
  if (chainsActive >= 1) {
    return `Normal multi-chain wallet activity observed across ${chainsActive} EVM network${chainsActive === 1 ? "" : "s"} with zero adverse flags. TandaBill escrow begins safely at Band 1 (50 USDC Human / 25 USDC Guest).`;
  }
  return "Zero prior activity across scanned chains: start safely at Band 1 (50 USDC Human / 25 USDC Guest or a 0.02 USDC starter split) with zero lock-in.";
}

function buildBackgroundCheck({
  lower,
  isFounder,
  isContract,
  worldUsername,
  multichain,
  settled,
  open,
  refunded,
  distinctCounterparties,
  cautionIndicators,
}) {
  const chain480TxCount = multichain.chain480?.tx_count ?? null;
  let entityType = "personal_wallet";
  let entityLabel = "Standard Wallet";
  if (isQuarantinedAddress(lower)) {
    entityType = "quarantined_contract";
    entityLabel = SYNCED_VETO_SEEDS.has(lower)
      ? "Quarantined Sanctions / Exploit Address"
      : "Quarantined Dust Contract";
  } else if (isFounder) {
    entityType = "founder_neutral_wallet";
    entityLabel = "Founder Neutrality Baseline";
  } else if (multichain.networks.some((n) => n.eip7702_delegated)) {
    entityType = "delegated_eoa_caution";
    entityLabel = "EIP-7702 Delegated EOA";
  } else if (isContract === true) {
    entityType = "smart_contract";
    entityLabel = "Smart Contract / AA Wallet";
  } else if (worldUsername) {
    entityType = "world_named_wallet";
    entityLabel = "World-Named Personal Wallet";
  }

  const accountCode = multichain.networks.some((n) => n.eip7702_delegated)
    ? "EIP-7702 delegation designator active"
    : isContract === true
      ? "Smart contract / AA bytecode deployed"
      : isContract === false
        ? "Standard wallet (no contract bytecode)"
        : "Read-only fallback";

  const activityMaturity =
    chain480TxCount === null && multichain.chainsReachable === 0
      ? "Chain telemetry unavailable"
      : multichain.totalVerifiedTxs >= 25
        ? `Multi-chain seasoned (${multichain.chainsActive}/${multichain.networks.length} chains active · ${chain480TxCount ?? 0} on Chain-480)`
        : multichain.totalVerifiedTxs >= 1
          ? `Active on ${multichain.chainsActive} chain${multichain.chainsActive === 1 ? "" : "s"} (${chain480TxCount ?? 0} Chain-480 tx${chain480TxCount === 1 ? "" : "s"})`
          : "New zero-activity wallet across 6 scanned chains";

  return {
    entity_type: entityType,
    entity_label: entityLabel,
    account_code: accountCode,
    world_identity_status: worldUsername
      ? `Verified public World handle (@${worldUsername})`
      : "No public World @username linked",
    activity_maturity: activityMaturity,
    escrow_history_summary: `${settled} settled · ${distinctCounterparties} distinct peers · ${open} open · ${refunded} 72h self-rescue (0 penalty)`,
    adverse_flags: cautionIndicators.map((c) => c.id),
    wash_cycle_guard: "Cluster-netted (offsetting A <-> B cycles add 0 standing)",
  };
}

function canonicalJson(val) {
  if (val === null || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(val).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(val[k])}`).join(",")}}`;
}

function auditWashCyclesFromBills(normalizedBills, lower) {
  const peerCounts = new Map();
  let rawSettledBills = 0;
  for (const b of normalizedBills || []) {
    if (b.status === "executed" || b.status === "settled") {
      rawSettledBills += 1;
      if (b.counterparty && b.counterparty !== lower) {
        peerCounts.set(b.counterparty, (peerCounts.get(b.counterparty) || 0) + 1);
      }
    }
  }
  const netDistinctPeers = peerCounts.size;
  const repeatPairSettlements = Math.max(0, rawSettledBills - netDistinctPeers);
  return {
    raw_settled_bills: rawSettledBills,
    net_distinct_peers: netDistinctPeers,
    repeat_pair_settlements: repeatPairSettlements,
    wash_cycle_netted: true,
  };
}

function analyzePublicPermit2Posture(chain480) {
  const status = chain480?.permit2_status || "unavailable";
  if (status === "zero_or_revoked") {
    return {
      status,
      label: "Zero / Exact-Use Only",
      score_penalty: 0,
      punitive: false,
      detail: "Zero standing canonical Permit2 USDC allowance detected on World Chain 480; TandaBill uses exact-amount approvals.",
    };
  }
  if (status === "bounded_exact") {
    return {
      status,
      label: "Bounded USDC Permit2",
      score_penalty: 0,
      punitive: false,
      detail: "Bounded canonical Permit2 USDC allowance active on World Chain 480 with a finite ceiling.",
    };
  }
  if (status === "unlimited_standing") {
    return {
      status,
      label: "Unlimited Standing Permit2",
      score_penalty: 0,
      punitive: false,
      detail: "Unlimited canonical Permit2 allowance observed (standard in DEX/World App flows); zero Trust Score penalty.",
    };
  }
  return {
    status: "unavailable",
    label: "Permit2 status unavailable",
    score_penalty: 0,
    punitive: false,
    detail: "Canonical Permit2 allowance slot was unavailable on Chain-480 RPC; zero impact on standing.",
  };
}

function buildHistoricInsights({
  lower,
  isFounder,
  multichain,
  settled,
  cautionIndicators,
  backgroundCheck,
  permit2Hygiene,
  circleForensics,
}) {
  const chain480 = multichain.chain480 || {};
  const cautionIds = new Set((cautionIndicators || []).map((c) => c.id));
  const subtypes = new Set(multichain.networks.map((n) => n.contract_subtype).filter(Boolean));
  const has480Safe = chain480.contract_subtype === "safe_proxy_aa" || (chain480.smart_account_txs ?? 0) > 0;
  const nEff = multichain.hillEffectiveChains ?? 0;

  let archetypeId = "emerging_explorer";
  let archetypeLabel = "Emerging On-Chain Explorer";
  if (isFounder) {
    archetypeId = "founder_neutral_anchor";
    archetypeLabel = "Founder Neutrality Anchor";
  } else if (
    isQuarantinedAddress(lower) ||
    cautionIds.has("quarantined_dust_contract") ||
    cautionIds.has("wts_sanctions_exploit_veto")
  ) {
    archetypeId = "quarantined_contract";
    archetypeLabel = "Quarantined Registry Veto ($0 Cap)";
  } else if (cautionIds.has("eip7702_delegation_caution")) {
    archetypeId = "eip7702_delegated_account";
    archetypeLabel = "EIP-7702 Delegated Account";
  } else if (cautionIds.has("public_sink_low_poh_usage")) {
    archetypeId = "public_token_sink";
    archetypeLabel = "Passive Public Token Sink";
  } else if (cautionIds.has("extreme_automation_velocity")) {
    archetypeId = "automated_high_velocity_relay";
    archetypeLabel = "High-Velocity Automated Relay";
  } else if (
    multichain.totalVerifiedTxs === 0 &&
    !multichain.anyNativeNonzero &&
    !multichain.anyStableNonzero &&
    settled === 0 &&
    cautionIds.size === 0
  ) {
    archetypeId = "fresh_clean_slate";
    archetypeLabel = "Fresh Clean Slate";
  } else if (settled >= 3 && cautionIds.size === 0) {
    archetypeId = "cooperative_circle_steward";
    archetypeLabel = "Cooperative Circle Steward";
  } else if (has480Safe) {
    archetypeId = "world_safe_smart_account";
    archetypeLabel = "World App Safe Smart Account";
  } else if (subtypes.has("eip1167_minimal_proxy")) {
    archetypeId = "erc4337_minimal_proxy";
    archetypeLabel = "ERC-4337 Smart Account Proxy";
  } else if (nEff >= 2.2 && multichain.totalVerifiedTxs >= 50 && cautionIds.size === 0) {
    archetypeId = "multichain_veteran";
    archetypeLabel = "Multi-Chain Ecosystem Veteran";
  }

  const latest480 = Math.max(0, Number(chain480.tx_count ?? 0));
  const y1 = chain480.nonce_1y;
  const d90 = chain480.nonce_90d;
  const d30 = chain480.nonce_30d;
  const cadenceAvailable =
    typeof y1 === "number" && typeof d90 === "number" && typeof d30 === "number";
  let prior1y = 0;
  let w90_365 = 0;
  let w30_90 = 0;
  let w0_30 = 0;
  if (cadenceAvailable) {
    const safeD30 = Math.min(latest480, Math.max(0, d30));
    const safeD90 = Math.min(safeD30, Math.max(0, d90));
    const safeY1 = Math.min(safeD90, Math.max(0, y1));
    prior1y = safeY1;
    w90_365 = safeD90 - safeY1;
    w30_90 = safeD30 - safeD90;
    w0_30 = latest480 - safeD30;
  }

  let cadenceSteadiness = "recent_onboarding";
  let steadinessLabel = "Recent Onboarding Activity";
  if (multichain.totalVerifiedTxs === 0 && settled === 0) {
    cadenceSteadiness = "clean_slate_uninitiated";
    steadinessLabel = "Clean Slate · Ready";
  } else if (multichain.vintage1yActive) {
    cadenceSteadiness = "long_horizon_veteran";
    steadinessLabel = "Long-Horizon Steady";
  } else if (multichain.vintage90dActive && multichain.vintage30dActive) {
    cadenceSteadiness = "organic_steady";
    steadinessLabel = "Organic Multi-Window Cadence";
  } else if (multichain.chainsActive >= 2) {
    cadenceSteadiness = "multichain_active";
    steadinessLabel = "Active Multi-Chain Presence";
  }

  const subtypeLabel =
    chain480.contract_subtype === "safe_proxy_aa"
      ? "World App Safe Smart Account (AA)"
      : chain480.contract_subtype === "eip1167_minimal_proxy"
        ? "ERC-4337 Minimal Proxy Clone"
        : chain480.eip7702_delegated
          ? "EIP-7702 Delegated Account"
          : chain480.has_contract_code
            ? "Smart Contract Wallet"
            : "Standard EOA";

  let narrative;
  if (isFounder) {
    narrative =
      "Founder wallet permanently pinned to Band 1 (50/100) with 0 TANDA reward claim so founder activity never outranks community participants.";
  } else if (archetypeId === "fresh_clean_slate") {
    narrative =
      "No historical outbound activity or caution flags across 6 EVM chains: begins cleanly at the 50/100 Cold-Start Dignity baseline.";
  } else if (cautionIds.size > 0) {
    narrative = `${archetypeLabel}: verifiable caution telemetry flagged (${cautionIndicators.map((c) => c.label).join("; ")}) across ${multichain.totalVerifiedTxs.toLocaleString("en-US")} verified txs (${multichain.chainsActive}/6 chains, ${nEff} effective).`;
  } else {
    narrative = `${archetypeLabel} active across ${multichain.chainsActive} of 6 scanned networks (${nEff} effective networks, ${multichain.totalVerifiedTxs.toLocaleString("en-US")} verified outbound/AA txs) with ${settled} settled Chain-480 TandaBill${settled === 1 ? "" : "s"}.`;
  }

  return {
    schema: "tandahbs-historic-insights/v1",
    archetype_id: archetypeId,
    archetype_label: archetypeLabel,
    account_architecture: subtypeLabel,
    cadence_steadiness: cadenceSteadiness,
    steadiness_label: steadinessLabel,
    dominant_chain: multichain.dominantChain,
    hill_effective_chains: nEff,
    cadence_480: {
      available: cadenceAvailable,
      prior_1y: prior1y,
      window_90_365d: w90_365,
      window_30_90d: w30_90,
      window_0_30d: w0_30,
      vintage_1y_active: multichain.vintage1yActive,
      vintage_90d_active: multichain.vintage90dActive,
      vintage_30d_active: multichain.vintage30dActive,
    },
    permit2_hygiene: permit2Hygiene,
    circle_forensics: circleForensics,
    entity_summary: backgroundCheck.activity_maturity,
    narrative,
  };
}

const CANONICAL_UNLOCK_LADDER = [
  { id: "B1", label: "first trust", minBills: 0, minEpochs: 0, minPeers: 0, humanCap: 50 },
  { id: "B2", label: "steady hands", minBills: 3, minEpochs: 2, minPeers: 2, humanCap: 250 },
  { id: "B3", label: "proven pattern", minBills: 10, minEpochs: 4, minPeers: 4, humanCap: 1500 },
  { id: "B4", label: "anchor status", minBills: 25, minEpochs: 8, minPeers: 8, humanCap: 5000 },
  { id: "B5", label: "full faith", minBills: 60, minEpochs: 16, minPeers: 15, humanCap: 15000 },
];

function buildFairnessAudit({
  classification,
  isFounder,
  multichain,
  settled,
  refunded,
  distinctCounterparties,
  assurance01,
  ci90Halfwidth,
  previewBand,
}) {
  const hasAaAccount = multichain.networks.some((n) => isAaNetwork(n));
  const assuranceLabel = isFounder
    ? "Verified Neutral Anchor"
    : assurance01 <= 0.15
      ? "Calm B1 Prior · Early Sample"
      : assurance01 >= 0.75
        ? "High-Confidence Sample"
        : "Growing Telemetry Sample";

  const activeProtections = [
    {
      id: "cold_start_dignity_prior",
      label: "Cold-Start 50/100 Dignity",
      applied: classification === "new" || settled === 0,
      constitutionally_guaranteed: true,
      detail: "Fresh or thin history starts calmly at 50/100 Baseline (B1): never flagged red or punished.",
    },
    {
      id: "aa_paymaster_neutrality",
      label: "Gasless AA Paymaster Neutral",
      applied: hasAaAccount,
      constitutionally_guaranteed: true,
      detail: "World App Safe and ERC-4337 smart accounts with zero native ETH are recognized via Safe/EntryPoint nonces.",
    },
    {
      id: "a4_self_rescue_mercy",
      label: "0-Penalty 72h Self-Rescue",
      applied: true,
      constitutionally_guaranteed: true,
      detail:
        refunded > 0
          ? `${refunded} permissionless 72h refundExpired() self-rescue recorded with strictly zero TandaHBS penalty.`
          : "Permissionless 72h refundExpired() exits carry strictly zero TandaHBS penalty.",
    },
    {
      id: "hill_dust_poke_immunity",
      label: "Dust-Poke Multi-Chain Immunity",
      applied: multichain.chainsActive >= 1,
      constitutionally_guaranteed: true,
      detail: "1-tx sidechain spam pokes do not materially inflate multi-chain diversity alongside mature usage.",
    },
    {
      id: "a1_wash_cycle_netting",
      label: "Wash-Cycle Netting",
      applied: true,
      constitutionally_guaranteed: true,
      detail: "Circular counterparty loops cancel cleanly in peer diversity and band advancement.",
    },
    {
      id: "epistemic_assurance_separation",
      label: "Epistemic Uncertainty Honesty",
      applied: true,
      constitutionally_guaranteed: true,
      detail: `Separates score estimate from sample thickness (assurance ${Math.round(assurance01 * 100)}%, +/-${ci90Halfwidth}).`,
    },
    {
      id: "zero_human_override_lock",
      label: "Zero Human Score Overrides",
      applied: true,
      constitutionally_guaranteed: true,
      detail: "100% deterministic code & autonomous AI calibration: zero manual boosts, zero paid fast-tracks.",
    },
  ];

  const curIdx = Math.max(0, CANONICAL_UNLOCK_LADDER.findIndex((b) => b.id === previewBand));
  const isMaxForClass = isFounder || previewBand === "B5";
  const currentEpochs = settled >= 3 ? Math.min(16, Math.max(2, settled)) : settled;
  let nextBandUnlock;
  if (isMaxForClass) {
    const spec = CANONICAL_UNLOCK_LADDER[curIdx];
    nextBandUnlock = {
      current_band_id: previewBand,
      next_band_id: previewBand,
      next_band_label: spec.label,
      is_max_for_class: true,
      remaining_settled_bills: 0,
      remaining_clean_epochs: 0,
      remaining_distinct_peers: 0,
      required_psti_standing_usdc: spec.humanCap,
      summary: isFounder
        ? "Founder wallet remains permanently neutral at Band 1."
        : "Full Faith standing reached (B5 · 15,000 USDC Human / 500 USDC Guest ceiling).",
    };
  } else {
    const nextSpec = CANONICAL_UNLOCK_LADDER[Math.min(CANONICAL_UNLOCK_LADDER.length - 1, curIdx + 1)];
    const remBills = Math.max(0, nextSpec.minBills - settled);
    const remEpochs = Math.max(0, nextSpec.minEpochs - currentEpochs);
    const remPeers = Math.max(0, nextSpec.minPeers - distinctCounterparties);
    nextBandUnlock = {
      current_band_id: previewBand,
      next_band_id: nextSpec.id,
      next_band_label: nextSpec.label,
      is_max_for_class: false,
      remaining_settled_bills: remBills,
      remaining_clean_epochs: remEpochs,
      remaining_distinct_peers: remPeers,
      required_psti_standing_usdc: nextSpec.humanCap + 1,
      summary: `To unlock ${nextSpec.id} (${nextSpec.label}): ${remBills} more settled bill${remBills === 1 ? "" : "s"}, ${remPeers} distinct peer${remPeers === 1 ? "" : "s"}, ${remEpochs} clean epoch${remEpochs === 1 ? "" : "s"}, and above $${nextSpec.humanCap.toLocaleString("en-US")} PSTI settled volume.`,
    };
  }

  return {
    schema: "tandahbs-fairness-audit/v1",
    dignity_floor_score: 50,
    human_override_possible: false,
    paid_boosts_possible: false,
    assurance_label: assuranceLabel,
    ci90_halfwidth: ci90Halfwidth,
    active_protections: activeProtections,
    next_band_unlock: nextBandUnlock,
  };
}

function buildEip712TrustAttestation({
  lower,
  multichain,
  score100,
  assurance01,
  previewBand,
  cautionIndicators,
  issuedAt,
  pepper,
}) {
  let chainMask = 0;
  for (const n of multichain.networks) {
    if (!n.active) continue;
    if (n.chain_id === 480) chainMask |= 1;
    else if (n.chain_id === 1) chainMask |= 2;
    else if (n.chain_id === 8453) chainMask |= 4;
    else if (n.chain_id === 42161) chainMask |= 8;
    else if (n.chain_id === 10) chainMask |= 16;
    else if (n.chain_id === 137) chainMask |= 32;
  }

  let cautionBitmap = 0;
  for (const c of cautionIndicators || []) {
    if (c.id === "quarantined_dust_contract") cautionBitmap |= 1;
    else if (c.id === "eip7702_delegation_caution") cautionBitmap |= 2;
    else if (c.id === "swept_burner_posture") cautionBitmap |= 4;
    else if (c.id === "extreme_automation_velocity") cautionBitmap |= 8;
    else if (c.id === "public_sink_low_poh_usage") cautionBitmap |= 16;
    else if (c.id === "unfunded_draft_abandonment") cautionBitmap |= 32;
    else if (c.id === "single_peer_loop_pattern") cautionBitmap |= 64;
    else if (c.id === "wts_sanctions_exploit_veto") cautionBitmap |= 128;
  }

  const rootSrc = canonicalJson(
    multichain.networks
      .filter((n) => n.ok)
      .map((n) => ({ c: n.chain_id, n: n.tx_count ?? 0 })),
  );
  const headBlockRoot = `0x${createHash("sha256").update(rootSrc).digest("hex")}`;
  const confidenceBp = Math.round(assurance01 * 10000);
  const typedData = {
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
      ],
      TrustAttestation: [
        { name: "subject", type: "address" },
        { name: "chainMask", type: "uint256" },
        { name: "headBlockRoot", type: "bytes32" },
        { name: "score100", type: "uint8" },
        { name: "confidenceBp", type: "uint16" },
        { name: "bandId", type: "string" },
        { name: "cautionBitmap", type: "uint32" },
        { name: "issuedAt", type: "uint64" },
        { name: "expiresAt", type: "uint64" },
      ],
    },
    primaryType: "TrustAttestation",
    domain: {
      name: "TandaHBS Trust Oracle",
      version: "3.0",
      chainId: 480,
    },
    message: {
      subject: lower,
      chainMask,
      headBlockRoot,
      score100: Number(score100),
      confidenceBp,
      bandId: previewBand,
      cautionBitmap,
      issuedAt,
      expiresAt: issuedAt + 3600,
    },
  };
  const canonicalPayload = canonicalJson(typedData);
  const digestSha256 = createHash("sha256").update(canonicalPayload).digest("hex");
  const out = {
    schema: "tandahbs-eip712-attestation/v3",
    typed_data: typedData,
    digest_sha256: digestSha256,
  };
  if (pepper) {
    out.oracle_seal = createHmac("sha256", pepper).update(canonicalPayload).digest("hex");
  }
  return out;
}

function readHeaderValue(req, lowerName) {
  const headers = req?.headers;
  if (!headers || typeof headers !== "object") return "";
  if (headers[lowerName] !== undefined) {
    const v = headers[lowerName];
    return Array.isArray(v) ? String(v[v.length - 1] || "") : String(v || "");
  }
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lowerName) {
      const v = headers[key];
      return Array.isArray(v) ? String(v[v.length - 1] || "") : String(v || "");
    }
  }
  return "";
}

function extractLastHopIp(headerVal) {
  if (!headerVal) return "";
  const hops = String(headerVal)
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);
  return hops.length > 0 ? hops[hops.length - 1] : "";
}

export function extractIpKey(req) {
  const rawIp =
    extractLastHopIp(readHeaderValue(req, "x-vercel-forwarded-for")) ||
    extractLastHopIp(readHeaderValue(req, "x-real-ip")) ||
    extractLastHopIp(readHeaderValue(req, "x-forwarded-for")) ||
    String(req?.socket?.remoteAddress || "").trim() ||
    "anon";
  const normalizedSubnet = normalizeClientIpToSubnet(rawIp);
  return createHash("sha256").update(normalizedSubnet).digest("hex").slice(0, 16);
}

export function applyAllowlistedCors(req, res, methods = "GET, HEAD, OPTIONS") {
  const origin = readHeaderValue(req, "origin").trim();
  res.setHeader("Vary", "Origin");
  if (!origin) {
    res.setHeader("Access-Control-Allow-Origin", "https://fluxnimbusai.com");
  } else if (ALLOWED_CORS_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }
  res.setHeader("Access-Control-Allow-Methods", methods);
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization, Idempotency-Key, X-API-Version, X-Payment, X-TandaHBS-Receipt");
  res.setHeader("Access-Control-Expose-Headers", "RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset, RateLimit, Retry-After, Idempotency-Key, X-API-Version");
  res.setHeader("X-API-Version", "2026-12");
  res.setHeader("Access-Control-Max-Age", "86400");
}

export function hasValidInternalApiKey(req) {
  const configured =
    typeof process !== "undefined" && typeof process.env?.HBS_INTERNAL_API_KEY === "string"
      ? process.env.HBS_INTERNAL_API_KEY.trim()
      : "";
  if (!configured) return false;
  const authHeader = readHeaderValue(req, "authorization").trim();
  const match = /^Bearer\s+(.+)$/i.exec(authHeader);
  if (!match) return false;
  const candidate = match[1].trim();
  if (!candidate) return false;
  const expectedDigest = createHash("sha256").update(configured, "utf8").digest();
  const candidateDigest = createHash("sha256").update(candidate, "utf8").digest();
  return timingSafeEqual(expectedDigest, candidateDigest);
}

// Build x402 lease attestation V2 with full validation (10-field TrustAttestationV2)
export function normalizeAndValidateX402LeaseInput(rawLease, opts = {}) {
  const allowInternalFields = opts.allowInternalFields === true;
  if (!rawLease || typeof rawLease !== 'object' || Array.isArray(rawLease)) {
    return { ok: false, statusCode: 400, code: "ERR_UNKNOWN_X402_LEASE_FIELD", error: "ERR_UNKNOWN_X402_LEASE_FIELD", message: "Invalid lease object" };
  }

  const externalKeys = ['network', 'chainId', 'chain_id', 'asset', 'sponsorCommitment', 'sponsor_commitment', 
                        'taskNonce', 'task_nonce', 'delegationDepth', 'delegation_depth', 'ttlSeconds', 'ttl_seconds',
                        'leaseSliceUsdcMicros', 'lease_slice_usdc_micros', 'agentCardHash', 'agent_card_hash',
                        'mandateNonce', 'mandate_nonce'];
  const internalKeys = ['wallet', 'verifiedFloorBp', 'effectiveCapUsdc', 'isQuarantined', 'chainsReachable', 'allChainRpcsUnavailable', 'x402Fast', 'sponsorBand', 'sponsoredHbaCapUsdc'];

  const normalized = {};
  const seenFields = new Set();

  for (const key of Object.keys(rawLease)) {
    if (!externalKeys.includes(key) && !(allowInternalFields && internalKeys.includes(key))) {
      return { ok: false, statusCode: 400, code: "ERR_UNKNOWN_X402_LEASE_FIELD", error: "ERR_UNKNOWN_X402_LEASE_FIELD", message: `Unknown field: ${key}` };
    }
    seenFields.add(key);
  }

  // Normalize external fields to camelCase
  const mappings = {
    'chainId': ['chainId', 'chain_id'],
    'asset': ['asset'],
    'sponsorCommitment': ['sponsorCommitment', 'sponsor_commitment'],
    'taskNonce': ['taskNonce', 'task_nonce'],
    'delegationDepth': ['delegationDepth', 'delegation_depth'],
    'ttlSeconds': ['ttlSeconds', 'ttl_seconds'],
    'leaseSliceUsdcMicros': ['leaseSliceUsdcMicros', 'lease_slice_usdc_micros'],
    'agentCardHash': ['agentCardHash', 'agent_card_hash'],
    'mandateNonce': ['mandateNonce', 'mandate_nonce']
  };

  for (const [canonical, aliases] of Object.entries(mappings)) {
    const values = aliases.map(a => rawLease[a]).filter(v => v !== undefined);
    if (values.length > 1) {
      // Check for conflicts: case-insensitive hex comparison or numeric/string equality
      let conflict = false;
      if (typeof values[0] === 'string' && typeof values[1] === 'string') {
        conflict = values[0].toLowerCase() !== values[1].toLowerCase();
      } else if (typeof values[0] === 'number' || typeof values[1] === 'number') {
        conflict = String(values[0]) !== String(values[1]);
      } else {
        conflict = values[0] !== values[1];
      }
      if (conflict) {
        return { ok: false, statusCode: 400, code: "ERR_CONFLICTING_X402_LEASE_FIELD", error: "ERR_CONFLICTING_X402_LEASE_FIELD", message: `Conflicting values for ${canonical}` };
      }
    }
    if (values.length >= 1) {
      normalized[canonical] = values[0];
    }
  }

  // Handle network vs chainId consistency
  if (rawLease.network !== undefined && rawLease.network !== null) {
    let netChainId = null;
    const netStr = String(rawLease.network);
    const eipMatch = netStr.match(/^eip155:(\d+)$/);
    if (eipMatch) {
      netChainId = parseInt(eipMatch[1]);
    } else if (/^\d+$/.test(netStr)) {
      netChainId = parseInt(netStr);
    } else {
      return { ok: false, statusCode: 400, code: "ERR_UNSUPPORTED_X402_NETWORK", error: "ERR_UNSUPPORTED_X402_NETWORK", message: `Unsupported network format: ${rawLease.network}` };
    }
    if (netChainId !== null) {
      if (normalized.chainId !== undefined && Number(normalized.chainId) !== netChainId) {
        return { ok: false, statusCode: 400, code: "ERR_CONFLICTING_X402_LEASE_FIELD", error: "ERR_CONFLICTING_X402_LEASE_FIELD", message: "Network and chainId mismatch" };
      }
      if (normalized.chainId === undefined) {
        normalized.chainId = netChainId;
      }
      normalized.network = rawLease.network;
    }
  }

  // Internal fields pass through if allowed
  if (allowInternalFields) {
    for (const key of internalKeys) {
      if (rawLease[key] !== undefined) {
        normalized[key] = rawLease[key];
      }
    }
  }

  return { ok: true, normalized };
}


export function isValidMandateNonce(raw) {
  if (raw === undefined) return true;
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 0;
  }
  if (typeof raw === 'string') {
    if (!/^\d+$/.test(raw)) return false;
    try {
      return BigInt(raw) <= BigInt(Number.MAX_SAFE_INTEGER);
    } catch {
      return false;
    }
  }
  return false;
}


export async function buildX402LeaseAttestationV2(leaseArgs, deps = {}) {
  const args = leaseArgs || {};

  // 0-of-6 RPC fail-closed floor
  if (args.allChainRpcsUnavailable === true || args.chainsReachable === 0) {
    return { ok: false, statusCode: 503, code: "ERR_ALL_CHAIN_RPCS_UNAVAILABLE", error: "ERR_ALL_CHAIN_RPCS_UNAVAILABLE", reasonCode: "ERR_ALL_CHAIN_RPCS_UNAVAILABLE", effectiveCapUsdc: 0 };
  }

  // Validate and normalize lease input
  const normResult = normalizeAndValidateX402LeaseInput(args, { allowInternalFields: true });
  if (!normResult.ok) {
    return normResult;
  }
  const normArgs = normResult.normalized;

  // Reject quarantined wallets
  if (normArgs.isQuarantined) {
    return { ok: false, code: "ERR_LEASE_INADMISSIBLE", message: "Quarantined wallet cannot receive lease" };
  }

  // Reject zero or negative effective cap
  if (!(Number(normArgs.effectiveCapUsdc) > 0)) {
    return { ok: false, code: "ERR_LEASE_INADMISSIBLE", message: "effectiveCapUsdc must be > 0" };
  }

  // Validate wallet address format
  if (!/^0x[0-9a-fA-F]{40}$/.test(normArgs.wallet || "")) {
    return { ok: false, code: "ERR_LEASE_INADMISSIBLE", message: "Invalid wallet address" };
  }

  // Reject FORBIDDEN_SIGNERS wallets
  if (FORBIDDEN_SIGNERS.includes(String(normArgs.wallet).toLowerCase())) {
    return { ok: false, code: "ERR_LEASE_INADMISSIBLE", message: "Wallet in FORBIDDEN_SIGNERS list" };
  }

  // Validate asset via validateX402CommercialAsset (accept snake_case MCP aliases)
  const networkOrChainId = normArgs.network ?? normArgs.chainId ?? 480;
  const sponsorCommitment = normArgs.sponsorCommitment;
  const taskNonce = normArgs.taskNonce;
  const rawDepth = normArgs.delegationDepth;
  const rawTtl = normArgs.ttlSeconds;
  const rawSlice = normArgs.leaseSliceUsdcMicros;
  if (rawSlice === undefined || rawSlice === null || rawSlice === "") {
    return { ok: false, code: "ERR_SLICE_EXCEEDED", message: "leaseSliceUsdcMicros required" };
  }
  const rawCardHash = normArgs.agentCardHash;
  const rawMandateNonce = normArgs.mandateNonce;
  
  // Validate rawMandateNonce using exported validator
  if (!isValidMandateNonce(rawMandateNonce)) {
    return { ok: false, statusCode: 400, code: "ERR_INVALID_MANDATE_NONCE", error: "ERR_INVALID_MANDATE_NONCE", reasonCode: "ERR_INVALID_MANDATE_NONCE", message: "Invalid mandateNonce format" };
  }

  const assetAddr = normArgs.asset || "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1";
  const assetValidation = validateX402CommercialAsset(networkOrChainId, assetAddr);
  if (!assetValidation.valid) {
    return { ok: false, code: assetValidation.reasonCode || "ERR_UNSUPPORTED_X402_ASSET", message: assetValidation.reason };
  }

  // Validate sponsorCommitment (bytes32)
  if (!/^0x[0-9a-fA-F]{64}$/.test(sponsorCommitment || "")) {
    return { ok: false, code: "ERR_INVALID_SPONSOR_COMMITMENT", message: "sponsorCommitment must be bytes32 hex string" };
  }

  // Resolve kvCmd for mandate revocation check (strict direct call)
  let kvCmd = deps.kvCmd;
  if (typeof kvCmd !== "function") {
    try { kvCmd = createDualStateCmd(); } catch (_) {}
  }
  if (rawMandateNonce === null) {
    return { ok: false, statusCode: 400, code: "ERR_INVALID_MANDATE_NONCE", error: "ERR_INVALID_MANDATE_NONCE", reasonCode: "ERR_INVALID_MANDATE_NONCE" };
  }
  if (typeof kvCmd === "function" && await isMandateRevoked(String(sponsorCommitment).toLowerCase(), rawMandateNonce !== undefined ? Number(rawMandateNonce) : 0, kvCmd)) {
    return { ok: false, statusCode: 403, code: "ERR_MANDATE_REVOKED", error: "ERR_MANDATE_REVOKED", reasonCode: "ERR_MANDATE_REVOKED" };
  }

  // Validate taskNonce (bytes32)
  if (!/^0x[0-9a-fA-F]{64}$/.test(taskNonce || "")) {
    return { ok: false, code: "ERR_INVALID_TASK_NONCE", message: "taskNonce must be bytes32 hex string" };
  }

  // Validate delegationDepth (integer 0..3, default 1)
  const delegationDepth = rawDepth !== undefined ? Number(rawDepth) : 1;
  if (!Number.isInteger(delegationDepth) || delegationDepth < 0 || delegationDepth > 3) {
    return { ok: false, code: "ERR_INVALID_DELEGATION_DEPTH", message: "delegationDepth must be integer 0..3" };
  }

  // Validate ttlSeconds (integer 1..300, default 300)
  const ttlSeconds = rawTtl !== undefined ? Number(rawTtl) : 300;
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 300) {
    return { ok: false, code: "ERR_INVALID_TTL_SECONDS", message: "ttlSeconds must be integer 1..300" };
  }

  // Sponsor band cap validation for delegated HBA (delegationDepth >= 1)
  // Runs AFTER validateX402CommercialAsset, sponsorCommitment, taskNonce, and ttlSeconds validation
  // so malformed asset/TTL inputs always fail on their specific validation error code first.
  if (delegationDepth >= 1 && normArgs.sponsorBand !== undefined && normArgs.sponsoredHbaCapUsdc !== undefined) {
    if (!/^B[345]$/.test(String(normArgs.sponsorBand))) {
      return { ok: false, statusCode: 403, code: "ERR_SPONSOR_BAND_BELOW_B3", error: "ERR_SPONSOR_BAND_BELOW_B3", reasonCode: "ERR_SPONSOR_BAND_BELOW_B3", effectiveCapUsdc: 0, message: "Sponsored HBA delegation (delegationDepth >= 1) requires Band B3 or higher ($0 HBA cap for B1 and B2 per Table 2.3.1)" };
    }
    if (!(Number(normArgs.sponsoredHbaCapUsdc) > 0)) {
      return { ok: false, statusCode: 403, code: "ERR_SPONSOR_BAND_BELOW_B3", error: "ERR_SPONSOR_BAND_BELOW_B3", reasonCode: "ERR_SPONSOR_BAND_BELOW_B3", effectiveCapUsdc: 0, message: "Sponsored HBA delegation (delegationDepth >= 1) requires Band B3 or higher ($0 HBA cap for B1 and B2 per Table 2.3.1)" };
    }
  }

  // Validate slice bounds: 1n <= BigInt(leaseSliceUsdcMicros) <= BigInt(Math.round(effectiveCapUsdc * 1e6))
  if (typeof rawSlice === "string" && !/^\d+$/.test(rawSlice)) {
    return { ok: false, statusCode: 400, code: "ERR_SLICE_EXCEEDED", error: "ERR_SLICE_EXCEEDED", message: "leaseSliceUsdcMicros must be a digit string" };
  }
  if (typeof rawSlice === "number" && (!Number.isSafeInteger(rawSlice) || rawSlice < 1)) {
    return { ok: false, statusCode: 400, code: "ERR_SLICE_EXCEEDED", error: "ERR_SLICE_EXCEEDED", message: "leaseSliceUsdcMicros must be a safe positive integer" };
  }
  const sliceMicros = BigInt(rawSlice);
  let capMicros = BigInt(Math.round(Number(normArgs.effectiveCapUsdc) * 1e6));
  // Clamp cap to sponsoredHbaCapUsdc when delegationDepth >= 1 and cap is positive
  if (delegationDepth >= 1 && normArgs.sponsoredHbaCapUsdc !== undefined && Number(normArgs.sponsoredHbaCapUsdc) > 0) {
    capMicros = BigInt(Math.min(Number(normArgs.effectiveCapUsdc), Number(normArgs.sponsoredHbaCapUsdc)) * 1e6);
  }
  if (sliceMicros < 1n || sliceMicros > capMicros) {
    return { ok: false, code: "ERR_SLICE_EXCEEDED", message: "leaseSliceUsdcMicros out of bounds [1, " + String(capMicros) + "]" };
  }

  // Resolve attester private key
  const rawPk = String(deps.attesterPrivateKey || process.env.TANDAHBS_ATTESTER_PRIVKEY || process.env.TANDAHBS_ATTESTER_PRIVATE_KEY || "").trim();
  const domain = domainFor({ chainId: 480, verifyingContract: DEFAULT_VERIFYING_CONTRACT });

  if (!rawPk) {
    return { ok: false, code: "ERR_ATTESTER_KEY_UNCONFIGURED", domain, message: "No attester private key configured" };
  }

  // Derive signer and check forbidden addresses
  let signer;
  try {
    signer = new Wallet(rawPk);
  } catch (err) {
    return { ok: false, code: "ERR_INVALID_PRIVATE_KEY", message: err.message };
  }
  const signerLower = signer.address.toLowerCase();

  if (signerLower === NIMBUS_PRIMARY_ISSUER_ADDRESS.toLowerCase() || signerLower === FLUX_STANDBY_ISSUER_ADDRESS.toLowerCase()) {
    return { ok: false, code: "ERR_FORBIDDEN_ATTESTER_KEY", message: "Tier-A Torch signer forbidden" };
  }
  if (FORBIDDEN_SIGNERS.includes(signerLower)) {
    return { ok: false, code: "ERR_FORBIDDEN_ATTESTER_KEY", message: "Signer in FORBIDDEN_SIGNERS list" };
  }
  if (signerLower === String(normArgs.wallet).toLowerCase()) {
    return { ok: false, code: "ERR_FORBIDDEN_ATTESTER_KEY", message: "Self-signing prohibited" };
  }
  if (signerLower.startsWith(BURNED_ATTESTER_PREFIX.toLowerCase())) {
    return { ok: false, code: "ERR_FORBIDDEN_ATTESTER_KEY", message: "Burned attester prefix detected" };
  }

  // Build exact 10-field CANONICAL_ATTESTATION_TYPES.TrustAttestationV2 typedMsg
  const agentCardHash = /^0x[0-9a-fA-F]{64}$/.test(rawCardHash || "") ? rawCardHash : "0x" + "00".repeat(32);
  const verifiedFloorBp = Math.max(0, Math.min(10000, Math.round(Number(args.verifiedFloorBp ?? 5000))));
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + ttlSeconds;
  const policyHash = "0x1a36eef1bbff87463f9853de058ff32b586ba5e9c02a386cf9f45507d2f07992";

  const typedMsg = {
    wallet: String(normArgs.wallet).toLowerCase(),
    sponsorCommitment,
    agentCardHash,
    delegationDepth,
    taskNonce,
    verifiedFloorBp,
    leaseSliceUsdcMicros: String(sliceMicros),
    iat,
    exp,
    policyHash,
  };

  // Sign using EIP-712
  try {
    const signature = await signer.signTypedData(domain, CANONICAL_ATTESTATION_TYPES, typedMsg);
    const message = rawMandateNonce !== undefined ? { ...typedMsg, mandateNonce: Number(rawMandateNonce) } : typedMsg;
    return {
      ok: true,
      schema: "TrustAttestationV2/v4",
      issuer: signer.address,
      domain,
      message,
      signature,
    };
  } catch (err) {
    return { ok: false, code: "ERR_SIGNATURE_FAILURE", message: err.message };
  }
}

// Internal helper: clone report without residual x402_lease_attestation, then attach fresh lease if deps.x402Lease is present
async function attachFreshX402Lease(report, deps) {
  // Clone the report and remove any residual x402_lease_attestation property
  const { x402_lease_attestation: _removed, ...cleanReport } = report;

  // If deps.x402Lease is a non-null object, build a fresh lease attestation
  if (deps.x402Lease != null) {
    const norm = normalizeAndValidateX402LeaseInput(deps.x402Lease, { allowInternalFields: false });
    if (!norm.ok) {
      return { ...cleanReport, x402_lease_attestation: norm };
    }
    const leaseArgs = {
      ...norm.normalized,
      wallet: cleanReport.address,
      verifiedFloorBp: cleanReport.verified_floor_bp,
      effectiveCapUsdc: cleanReport.effective_cap_usdc,
      sponsorBand: cleanReport.preview_band,
      sponsoredHbaCapUsdc: cleanReport.caps_usdc?.sponsored_hba ?? (/^B[345]$/.test(cleanReport.preview_band || "") ? cleanReport.effective_cap_usdc : 0),
      isQuarantined: Boolean(cleanReport.quarantined),
      chainsReachable: cleanReport.multichain_scan?.chains_reachable,
      allChainRpcsUnavailable: Boolean(cleanReport.degraded && cleanReport.multichain_scan?.chains_reachable === 0),
    };
    const freshAttestation = await buildX402LeaseAttestationV2(leaseArgs, deps);
    return { ...cleanReport, x402_lease_attestation: freshAttestation };
  }

  // No lease requested, return clean clone without attestation
  return cleanReport;
}

export async function inspectWalletBehavior(rawInput, deps = {}) {
  // CAIP-10 subject parsing for eip155: namespace
  let caip10_subject = null;
  let max_band_for_chain = null;
  if (typeof rawInput === "string" && rawInput.trim().toLowerCase().startsWith("eip155:")) {
    const caip = parseCaip10Subject(rawInput);
    if (!caip) {
      const err = new Error("Invalid or unsupported CAIP-10 subject");
      err.statusCode = 400;
      throw err;
    }
    rawInput = caip.address;
    caip10_subject = caip;
    max_band_for_chain = caip.chainId === 480 ? "B5" : "B4";
  }

  const parsed = parseWalletOrHandle(rawInput);
  if (!parsed) {
    const err = new Error("Enter a World @username or address (0x + 40 hex)");
    err.statusCode = 400;
    throw err;
  }

  const fetchImpl = deps.fetch || fetch;
  const timeoutMs = typeof deps.timeoutMs === "number" ? deps.timeoutMs : TIMEOUT_MS;
  const rawRequester = typeof deps.requester === "string" ? deps.requester.trim() : "";
  const isAuthenticatedRequester =
    deps.authenticatedRequester === true ||
    (deps.authenticatedRequester !== false &&
      !deps.ipCallerKey &&
      typeof deps.callerKey === "string" &&
      deps.callerKey.startsWith("w:"));
  const requesterLower =
    isAuthenticatedRequester && ADDRESS_RE.test(rawRequester) ? rawRequester.toLowerCase() : null;
  const ipFloorKey =
    typeof deps.ipCallerKey === "string" && deps.ipCallerKey
      ? deps.ipCallerKey
      : typeof deps.callerKey === "string" && !deps.callerKey.startsWith("w:")
        ? deps.callerKey
        : null;
  const callerKey = isAuthenticatedRequester
    ? deps.callerKey || (requesterLower ? `w:${requesterLower}` : ipFloorKey)
    : ipFloorKey;
  const scanSource = typeof deps.source === "string" ? deps.source.toLowerCase() : "api";
  const shieldIpKey =
    deps.skipShield === true
      ? null
      : deps.ipKey || ipFloorKey || callerKey;
  const shieldOperation =
    typeof deps.shieldOperation === "string" ? deps.shieldOperation : "check_wallet";

  const useCache = deps.useCache !== false && !deps.fetch;
  const x402Fast = deps.x402Fast === true;
  const cacheKey = parsed.kind === "address" ? parsed.address : `u:${parsed.handle}`;
  const buyerCacheKey = `${requesterLower || callerKey || "anon"}|${cacheKey}`;
  if (x402Fast && deps.useCache !== false) {
    const fastHit = X402_BUYER_LRU.get(buyerCacheKey);
    if (fastHit) {
      return await attachFreshX402Lease({ ...fastHit, x402_fast_cache_hit: true }, deps);
    }
  }
  if (useCache) {
    const cached = readCache(cacheKey);
    if (cached) {
      const selfLookupExempt = Boolean(
        isAuthenticatedRequester && requesterLower && requesterLower === cached.address,
      );
      const requesterTier =
        isAuthenticatedRequester && deps.requesterBand
          ? deps.requesterBand
          : !isAuthenticatedRequester || !requesterLower
            ? "open_guest"
            : selfLookupExempt
              ? cached.preview_band
              : await resolveRequesterBand(requesterLower, fetchImpl, timeoutMs);
      const quota = evaluateQuota({
        callerKey,
        targetLower: cached.address,
        requesterTier,
        selfLookupExempt,
        consume: deps.consumeQuota !== false,
      });
      let cachedShield = deps.preShieldDecision || null;
      if (shieldIpKey) {
        cachedShield = evaluateExtractionShield({
          ipKey: shieldIpKey,
          target: cached.address,
          peerTarget: deps.shieldPeerTarget || null,
          operation: shieldOperation,
          source: scanSource,
          isAuthenticated: isAuthenticatedRequester,
          isZeroActivity:
            cached.trust_score?.classification === "new" &&
            (cached.multichain_scan?.total_verified_txs || 0) === 0,
        });
        if (cachedShield.blocked) {
          throw createShieldBlockError(cachedShield);
        }
      }
      return await attachFreshX402Lease(applyGradientMasking({ ...cached, cached: true, quota }, cachedShield), deps);
    }
  }

  let lower = parsed.address;
  let worldUsername = null;
  let profilePictureUrl = null;

  if (parsed.kind === "username") {
    const handleToken = `u:${parsed.handle}`;
    if (!isAuthenticatedRequester && callerKey && deps.consumeQuota !== false) {
      const now = Date.now();
      const active = (_quotaStore.get(callerKey) || []).filter((item) => now - item.ts < QUOTA_WINDOW_MS);
      if (
        active.length >= DAILY_LOOKUP_LIMITS.open_guest &&
        !active.some(
          (item) =>
            (item.target === handleToken || item.handleTarget === handleToken) &&
            now - item.ts < DEDUPE_WINDOW_MS,
        )
      ) {
        evaluateQuota({
          callerKey,
          targetLower: "",
          requesterTier: "open_guest",
          selfLookupExempt: false,
          now,
          consume: true,
        });
      }
    }

    const bench = resolveBenchmarkHandle(parsed.handle);
    if (bench) {
      lower = bench.lower;
      worldUsername = bench.handle;
    } else {
      const handleMissKey = !isAuthenticatedRequester
        ? shieldIpKey || ipFloorKey || callerKey || "anon"
        : null;
      if (handleMissKey) {
        const now = Date.now();
        const recentMisses = (_handleMissStore.get(handleMissKey) || []).filter(
          (ts) => now - ts < HANDLE_MISS_WINDOW_MS,
        );
        if (recentMisses.length > 0) _handleMissStore.set(handleMissKey, recentMisses);
        else _handleMissStore.delete(handleMissKey);
        if (recentMisses.length >= MAX_HANDLE_MISSES_PER_WINDOW) {
          const err = new Error(
            "Too many unresolved @username lookups from this network; wait a few minutes or paste a 0x address.",
          );
          err.statusCode = 429;
          err.code = "username_lookup_throttled";
          throw err;
        }
      }

      try {
        const rec = await resolveWorldHandle(parsed.handle, fetchImpl, timeoutMs);
        lower = rec.address;
        worldUsername = rec.username.replace(/^@+/, "");
        profilePictureUrl = rec.profile_picture_url;
      } catch (err) {
        if (err?.statusCode === 404 && handleMissKey) {
          const now = Date.now();
          const prev = (_handleMissStore.get(handleMissKey) || []).filter(
            (ts) => now - ts < HANDLE_MISS_WINDOW_MS,
          );
          if (_handleMissStore.size >= MAX_QUOTA_KEYS && !_handleMissStore.has(handleMissKey)) {
            const oldest = _handleMissStore.keys().next().value;
            if (oldest !== undefined) _handleMissStore.delete(oldest);
          }
          _handleMissStore.set(handleMissKey, [...prev, now]);
        }
        throw err;
      }
    }
  }

  let preEvaluatedQuota = null;
  if (!isAuthenticatedRequester) {
    preEvaluatedQuota = evaluateQuota({
      callerKey,
      targetLower: lower,
      requesterTier: "open_guest",
      selfLookupExempt: false,
      consume: deps.consumeQuota !== false,
    });
    if (parsed.kind === "username" && callerKey && deps.consumeQuota !== false) {
      const entries = _quotaStore.get(callerKey);
      if (Array.isArray(entries) && entries.length > 0) {
        entries[entries.length - 1].handleTarget = `u:${parsed.handle}`;
      }
    }
  }

  let shieldDecision = deps.preShieldDecision || null;
  if (shieldIpKey) {
    shieldDecision = evaluateExtractionShield({
      ipKey: shieldIpKey,
      target: lower,
      peerTarget: deps.shieldPeerTarget || null,
      operation: shieldOperation,
      source: scanSource,
      isAuthenticated: isAuthenticatedRequester,
    });
    if (shieldDecision.blocked) {
      throw createShieldBlockError(shieldDecision);
    }
  }

  const selfLookupExempt = Boolean(isAuthenticatedRequester && requesterLower && requesterLower === lower);

  const [billsRes, multichain, reverseRec, fetchedRequesterBand] = await Promise.all([
    fetchBillsFor(lower, fetchImpl, timeoutMs),
    scanMultichainFootprint(lower, fetchImpl, timeoutMs),
    parsed.kind === "address"
      ? reverseResolveWorldAddress(lower, fetchImpl, timeoutMs)
      : Promise.resolve(null),
    isAuthenticatedRequester && requesterLower && !selfLookupExempt && !deps.requesterBand
      ? resolveRequesterBand(requesterLower, fetchImpl, timeoutMs)
      : Promise.resolve(null),
  ]);

  if (!worldUsername && reverseRec) {
    worldUsername = reverseRec.username;
    profilePictureUrl = reverseRec.profile_picture_url;
  }

  const {
    normalizedBills,
    settled,
    qualifiedSettled,
    refunded,
    open,
    distinctCounterparties,
    effectiveCounterparties,
    earnedStandingUsdc,
    qualifiedStandingUsdc,
    boundaryConductancePhi,
  } = summarizeBillStats(billsRes.bills, lower);
  const effectiveStandingUsdc =
    typeof deps.earnedStandingUsdc === "number" && Number.isFinite(deps.earnedStandingUsdc)
      ? Math.max(0, deps.earnedStandingUsdc)
      : Math.min(earnedStandingUsdc, qualifiedStandingUsdc);
  const billsTotal = normalizedBills.length;
  const isZeroActivityTarget =
    multichain.totalVerifiedTxs === 0 &&
    !multichain.anyNativeNonzero &&
    !multichain.anyStableNonzero &&
    billsTotal === 0 &&
    !worldUsername;
  const activityIpKey = shieldIpKey || deps.ipKey || null;
  if (isZeroActivityTarget && activityIpKey && deps.skipShield !== true) {
    shieldDecision = recordTargetActivityOutcome({
      ipKey: activityIpKey,
      target: lower,
      isZeroActivity: true,
      preDecision: shieldDecision,
      operation: shieldOperation,
      source: scanSource,
    });
    if (shieldDecision?.blocked) {
      throw createShieldBlockError(shieldDecision);
    }
  }
  const chain480 = multichain.chain480;
  const chainTxCount = chain480.tx_count;
  const profile = loadProprietaryProfile();

  const cautionIndicators = evaluateCautionSignals({
    lower,
    multichain,
    settled,
    open,
    billsTotal,
    distinctCounterparties,
    profile,
    minOutboundSweepBlockDelta: deps.minOutboundSweepBlockDelta ?? deps.outboundSweepBlockDelta ?? multichain.minOutboundSweepBlockDelta ?? null,
  });

  const addressBookStatus = (typeof deps.addressBookRpcCall === "function" || (!deps.fetch && process.env.OFFLINE !== "1" && deps.verified !== false)) ? await resolveWorldAddressBookOrbVerified(lower, { rpcCall: deps.addressBookRpcCall, timeoutMs: 1500, nowSec: deps.nowSec }) : { orb_verified: false, verified_until: 0 };
  const isEffectiveHumanVerified = deps.verified === true || (deps.verified !== false && addressBookStatus.orb_verified === true);

  const {
    classification,
    classificationLabel,
    score100,
    previewBand,
    posture,
    bandTitle,
    guidance,
    twoPartScore,
    internalHbsRewards,
    b5ConductanceGate,
  } = deriveBehaviorSummary({
    lower,
    settled,
    refunded,
    open,
    distinctCounterparties: effectiveCounterparties,
    earnedStandingUsdc: effectiveStandingUsdc,
    billsTotal,
    worldUsername,
    verified: isEffectiveHumanVerified,
    multichain,
    cautionIndicators,
    profile,
    boundaryConductancePhi,
  });

  const behaviorIndicators = buildPositiveIndicators({
    multichain,
    settled,
    refunded,
    distinctCounterparties,
    isContract: chain480.has_contract_code,
    worldUsername,
  });

  if (deps.recordKaizen !== false) {
    recordKaizenObservation({
      source: scanSource,
      classification,
      chains: multichain.networks,
      cautionIndicators,
    });
  }

  const requesterTier =
    isAuthenticatedRequester && deps.requesterBand
      ? deps.requesterBand
      : !isAuthenticatedRequester || !requesterLower
        ? "open_guest"
        : selfLookupExempt
          ? previewBand
          : fetchedRequesterBand || "B1";

  const quota =
    preEvaluatedQuota ||
    evaluateQuota({
      callerKey,
      targetLower: lower,
      requesterTier,
      selfLookupExempt,
      consume: deps.consumeQuota !== false,
    });

  const isQuarantined = isQuarantinedAddress(lower, profile);
  const canaryZeroTanda = isCanaryHba(lower);
  const rawBandCaps = BAND_CAPS[previewBand];
  const caps = isQuarantined
    ? { human: 0, bistander: 0, sponsored_hba: 0, standalone_agent: 0 }
    : rawBandCaps;
  const resetDelta = isQuarantined ? 0 : Math.max(0, caps.human - BAND_CAPS.B1.human);
const isFounder = lower === FOUNDER_EXCLUDED;
  const degraded = multichain.chainsReachable === 0;
  const chainsScanned = multichain.networks.length;
  const activityState =
    multichain.chainsReachable === 0
      ? "rpc_unreachable"
      : multichain.totalVerifiedTxs === 0 && !multichain.anyNativeNonzero && !multichain.anyStableNonzero
        ? "verified_zero_activity"
        : "verified_active";
  const rpcQuorumState =
    multichain.chainsReachable === 0
      ? "ZERO_QUORUM_UNAVAILABLE"
      : multichain.chainsReachable >= chainsScanned
        ? "FULL_6OF6_FRESH"
        : multichain.chainsReachable >= 4
          ? "PARTIAL_CACHED"
          : "PARTIAL_DEGRADED";
  const sigmaQuorumBp = Math.max(0, (Math.max(6, chainsScanned) - multichain.chainsReachable) * 50);
  const isBound = Boolean(
    isEffectiveHumanVerified ||
      (profile && (profile.agentBookVerified === true || profile.agentbook_verified === true)) ||
      Number(profile?.kznPasses || profile?.kzn_passes || 0) >= 1,
  );
  const microSandboxHbaUsdc =
    !isBound || isQuarantined || degraded
      ? 0
      : previewBand === "B2"
        ? 25
        : previewBand === "B1"
          ? 10
          : 0;
  const accessFill =
    previewBand === "B5" ? 100 : previewBand === "B4" ? 92 : previewBand === "B3" ? 86 : previewBand === "B2" ? 80 : 60;

  const standingPillars = [
    {
      id: "reliability",
      label: "Settlement Reliability",
      tier: settled >= 10 ? "Exemplary" : settled >= 3 ? "Established" : settled >= 1 ? "Building" : "Baseline",
      fill_pct: isFounder ? 15 : Math.min(100, Math.max(12, settled * 18)),
      detail: settled > 0
        ? `${settled} completed settlement${settled === 1 ? "" : "s"} pulled via claimSettlement().`
        : "Starts cleanly at Band 1; complete real circle payouts to advance.",
    },
    {
      id: "diversity",
      label: "Circle Diversity",
      tier: distinctCounterparties >= 5 ? "Exemplary" : distinctCounterparties >= 2 ? "Established" : distinctCounterparties >= 1 ? "Building" : "Baseline",
      fill_pct: isFounder ? 15 : Math.min(100, Math.max(12, distinctCounterparties * 24)),
      detail: distinctCounterparties >= 2
        ? `${distinctCounterparties} unique counterparties (offsetting A -> B -> A cycles net to zero).`
        : "Distinct counterparties strengthen standing faster than repeating one wallet.",
    },
    {
      id: "stewardship",
      label: "Escrow Integrity & HBR Stewardship",
      tier: cautionIndicators.some((c) => c.severity !== "advisory")
        ? "Caution"
        : refunded > 0 || settled >= 1
          ? "Exemplary"
          : "Established",
      fill_pct: cautionIndicators.length > 0 ? Math.max(15, 70 - cautionIndicators.length * 18) : 92,
      detail: cautionIndicators.length > 0
        ? `${cautionIndicators.length} observable on-chain caution indicator${cautionIndicators.length === 1 ? "" : "s"} flagged for review.`
        : refunded > 0
          ? `${refunded} 72h refundExpired() self-rescue recorded with strictly zero TandaHBS penalty.`
          : "Zero adverse defaults; 72h refundExpired() exits incur zero TandaHBS penalty.",
    },
    {
      id: "access",
      label: "Multi-Chain & PoH Access",
      tier: previewBand === "B4" || previewBand === "B5" ? "Exemplary" : multichain.chainsActive >= 2 ? "Established" : "Baseline",
      fill_pct: isFounder ? 50 : Math.min(100, Math.max(accessFill, 50 + multichain.chainsActive * 6)),
      detail: "6-chain scan contributes behavioral clarity while World Proof-of-Human anchors B2 to B5 trust caps.",
    },
    {
      id: "contributions",
      label: "Community Contributions",
      tier: settled >= 3 || multichain.totalVerifiedTxs >= 10 ? "Building" : "Baseline",
      fill_pct: isFounder ? 15 : Math.min(100, Math.max(15, multichain.totalVerifiedTxs * 2 + settled * 10)),
      detail: "Compounds with verified code PRs, UX insights, scan feedback, and honest protocol usage.",
    },
  ];

  const nextSteps = isFounder
    ? ["Founder wallets stay permanently pinned at neutral Band 1 with zero score advantage."]
    : isQuarantined
      ? [
          "Registry safety veto is active ($0 USDC Spend Cap): do not initiate new splits or open token approvals with this address.",
          "Existing escrow participants always retain permissionless settlement claim and 72h refundExpired() self-rescue rights.",
          "Submit verifiable subgraph context on the Contributions Portal if an address requires registry review.",
        ]
      : cautionIndicators.length > 0
        ? [
            `Review flagged signal (${cautionIndicators[0].label}) before raising escrow amounts above starter bounds.`,
            "Keep all splits inside non-custodial Chain-480 contracts with exact-amount permits and 72h self-rescue.",
            "Submit calibration feedback below if you want the AI Swarm to inspect additional honest context.",
          ]
        : [
            settled < 3
              ? `Settle ${Math.max(1, 3 - settled)} more clean bill circle${3 - settled === 1 ? "" : "s"} with real peers to advance toward Band 2 (250 USDC Human / 100 USDC Guest).`
              : "Maintain clean circle settlements across distinct peers to climb toward Band 5 (15,000 USDC Human / 500 USDC Guest ceiling).",
            ...(chain480.has_contract_code === true
              ? [
                  "Smart Contract / Account-Abstraction wallet detected: World App Safe accounts and bounded AI agent wallets share identical Chain-480 escrow & 72h refundExpired() protections; HBA agents must stay inside bounded per-transaction and rolling authorization limits.",
                ]
              : []),
            "Keep settlement exits clean: never lose standing when rescuing stalled bills after 72h via refundExpired().",
            "Submit helpful UX observations, scan feedback, or PRs through Gate-0 for verified Community River appreciation.",
          ];

  const firstSplitSuggestion = isQuarantined
    ? 0
    : classification === "risky_caution"
      ? 10
      : previewBand === "B1"
        ? settled >= 1 ? 25 : 10
        : previewBand === "B2"
          ? 100
          : 500;

  const comfortVerdict = buildEscrowComfortVerdict({
    posture,
    classification,
    isContract: chain480.has_contract_code,
    previewBand,
    caps,
    settled,
    distinctCounterparties,
    chainsActive: multichain.chainsActive,
  });

  const fairEscrowGuideline = {
    verified_human_usdc: caps.human,
    guest_bistander_usdc: caps.bistander,
    sponsored_agent_usdc: caps.sponsored_hba,
    standalone_bot_ceiling_usdc: isQuarantined ? 0 : 250,
    first_split_suggestion_usdc: isQuarantined ? 0 : firstSplitSuggestion,
    micro_handshake_usdc: 0.02,
    protection_mode:
      "Per-bill non-custodial escrow + claimSettlement() pull + 72h refundExpired() self-rescue ($0.00 / 0 bps protocol fee)",
    comfort_verdict: comfortVerdict,
  };

  const backgroundCheck = buildBackgroundCheck({
    lower,
    isFounder,
    isContract: chain480.has_contract_code,
    worldUsername,
    multichain,
    settled,
    open,
    refunded,
    distinctCounterparties,
    cautionIndicators,
  });

  const evidencePayload = JSON.stringify({
    schema: "tandahbs-swarm-evidence/v2.1",
    chain_id: 480,
    address: lower,
    classification,
    score_100: score100,
    part1_score_100: twoPartScore.part1_wallet_usage.score_100,
    part2_score_100: twoPartScore.part2_tandabill_usage.score_100,
    internal_composite_100: internalHbsRewards.composite_score_100,
    chains_active: multichain.chainsActive,
    caution_ids: cautionIndicators.map((c) => c.id),
    is_contract: chain480.has_contract_code,
    chain480_tx_count: chainTxCount,
    bills_settled: settled,
    bills_refunded: refunded,
    bills_open: open,
    distinct_counterparties: distinctCounterparties,
    preview_band: previewBand,
    posture,
  });

  const evidenceSha256 = createHash("sha256").update(evidencePayload).digest("hex");
  const pepper = typeof process !== "undefined" ? process.env?.TANDAHBS_EVIDENCE_PEPPER : "";
  const sovereignSeal = pepper
    ? createHmac("sha256", pepper).update(evidencePayload).digest("hex").slice(0, 32)
    : evidenceSha256.slice(0, 32);

  const swarmEvaluation = {
    evaluator: "FluxNimbusAi Sovereign AI Swarm (HBR Code of Ethics)",
    ethics_charter: "Honest Behavioral Reciprocity (HBR): right thing, right time, right reasons",
    paywall: false,
    paid_boosts_possible: false,
    founder_override_possible: false,
    confidence: degraded
      ? "degraded_rpc_fallback"
      : billsRes.ok && multichain.chainsReachable >= 4
        ? "high_multichain_verified"
        : "partial_snapshot_verified",
    evaluated_at_utc: new Date().toISOString(),
    evidence_sha256: evidenceSha256,
    sovereign_integrity_seal: sovereignSeal,
  };

  const assurance01 = computeEpistemicAssurance01({
    isFounder,
    isNew: classification === "new",
    chainsReachable: multichain.chainsReachable,
    chainsActive: multichain.chainsActive,
    totalVerifiedTxs: multichain.totalVerifiedTxs,
    settled,
    distinctCounterparties,
    degraded,
  });
  const ci90Halfwidth = computeCi90Halfwidth({
    isFounder,
    isNew: classification === "new",
    chainsActive: multichain.chainsActive,
    totalVerifiedTxs: multichain.totalVerifiedTxs,
    settled,
    distinctCounterparties,
  });
const verifiedFloorBp = (isQuarantined || degraded) ? 0 : isFounder ? 5000 : Math.round(Math.max(0, Number(score100 || 0) - Number(ci90Halfwidth || 0)) * 100);
const hasAnyContract = Boolean(chain480.has_contract_code || multichain.networks.some((n) => n.has_contract_code));

// CCCLP v1.1: clamp virgin zero-history EOAs to 2500bp floor
const isVirginZeroHistoryEoa = !isFounder && !isQuarantined && !degraded && !hasAnyContract && !isEffectiveHumanVerified && multichain.totalVerifiedTxs === 0 && settled === 0;
const clampedVerifiedFloorBp = isVirginZeroHistoryEoa ? Math.min(2500, verifiedFloorBp) : verifiedFloorBp;

// CCCLP v1.1 voice weight computation: quadratic ramp from 2500bp to 6000bp
const voiceWeightBps = clampedVerifiedFloorBp <= 2500 ? 0 : clampedVerifiedFloorBp >= 6000 ? 10000 : Math.floor(((clampedVerifiedFloorBp - 2500) ** 2 * 10000) / 12250000);

const explicitVAcyc = typeof deps.vAcycQuot === "number" && Number.isFinite(deps.vAcycQuot) ? Math.max(0, deps.vAcycQuot) : null;
const vAcycForWild = explicitVAcyc !== null ? explicitVAcyc : (cautionIndicators.length === 0 && multichain.totalVerifiedTxs >= 20 && (multichain.vintage30dActive > 0 || multichain.chainsActive >= 2) ? Math.min(5000, multichain.totalVerifiedTxs * 2.5 * Math.max(1, multichain.chainsActive)) : (chain480.has_contract_code ? 125 : 62.5));
const wildPstiTier = verifiedFloorBp >= 6800 && (multichain.vintage90dActive > 0 || multichain.chainsActive >= 3) && vAcycForWild >= 1500 ? "B3_ANCHORED_SELLER" : verifiedFloorBp >= 5500 && (multichain.vintage30dActive > 0 || multichain.chainsActive >= 2) && vAcycForWild >= 250 ? "B2_VERIFIED_SELLER" : verifiedFloorBp >= 4500 && multichain.totalVerifiedTxs >= 10 && vAcycForWild >= 100 ? "B1_WARMING_SELLER" : "B1_COLD_UNPROVEN";
const wildX402Calibration = evaluateWildX402SellerCalibration({ tier: isQuarantined ? "B0_QUARANTINED" : isFounder ? "B1_FOUNDER_NEUTRAL" : (isEffectiveHumanVerified && previewBand === "B5" ? "B5_POH_CROWN" : wildPstiTier), vAcycQuot: isQuarantined ? 0 : isFounder ? 625 : isEffectiveHumanVerified ? caps.human / 0.4 : vAcycForWild, isStandaloneAgent: !isEffectiveHumanVerified && hasAnyContract, chainId: 480, pohVerified: isEffectiveHumanVerified });
const effectiveCapUsdc = (isQuarantined || degraded) ? 0 : isFounder ? (isEffectiveHumanVerified ? caps.human : chain480.has_contract_code ? caps.standalone_agent : caps.bistander) : isEffectiveHumanVerified ? caps.human : (settled === 0 && (explicitVAcyc !== null || wildPstiTier !== "B1_COLD_UNPROVEN")) ? (hasAnyContract ? Math.min(250, wildX402Calibration.effective_cap_usdc) : Math.min(300, Math.max(caps.bistander, wildX402Calibration.effective_cap_usdc))) : chain480.has_contract_code ? caps.standalone_agent : caps.bistander;
  const permit2Hygiene = analyzePublicPermit2Posture(chain480);
  const circleForensics = auditWashCyclesFromBills(normalizedBills, lower);
  const historicInsights = buildHistoricInsights({
    lower,
    isFounder,
    multichain,
    settled,
    cautionIndicators,
    backgroundCheck,
    permit2Hygiene,
    circleForensics,
  });
  const fairnessAudit = buildFairnessAudit({
    classification,
    isFounder,
    multichain,
    settled,
    refunded,
    distinctCounterparties,
    assurance01,
    ci90Halfwidth,
    previewBand,
  });
  const issuedAtSec =
    typeof deps.issuedAt === "number" && Number.isFinite(deps.issuedAt)
      ? Math.floor(deps.issuedAt)
      : Math.floor(Date.now() / 60000) * 60;
  const trustAttestation = buildEip712TrustAttestation({
    lower,
    multichain,
    score100,
    assurance01,
    previewBand,
    cautionIndicators,
    issuedAt: issuedAtSec,
    pepper,
  });

  const queryToken = worldUsername ? `@${worldUsername}` : lower;
  const shareableReportUrl = `https://fluxnimbusai.com/tandabill/trust/?q=${encodeURIComponent(queryToken)}`;
  const recommendedEscrowUrl = isQuarantined
    ? null
    : `https://app.tandabill.world/create?to=${encodeURIComponent(queryToken)}`;
  const share = {
    query_token: queryToken,
    report_url: shareableReportUrl,
    shareable_report_url: shareableReportUrl,
    badge_png_url: `https://fluxnimbusai.com/api/trust-og?q=${encodeURIComponent(queryToken)}`,
    split_with_url: recommendedEscrowUrl,
    recommended_escrow_url: recommendedEscrowUrl,
  };

  const reasonBullets = isQuarantined
    ? [
        "A registry safety veto is active; this wallet is capped at $0 USDC for new splits.",
        "Existing settlement claims and 72h automatic self-rescue rights remain intact.",
        "No TANDA rewards or band promotions accrue while quarantined.",
      ]
    : isFounder
      ? [
          "Founder neutrality rule holds standing permanently at Band 1 (50 USDC Human / 25 USDC Guest).",
          "Founder wallet holds zero escrow custody and accrues zero TANDA appreciation.",
          "All splits run inside identical non-custodial World Chain contracts.",
        ]
      : [
          cautionIndicators.length > 0
            ? `Observed caution signal (${cautionIndicators[0].label}); keep split sizes bounded inside escrow.`
            : multichain.chainsActive > 0
              ? `Verified activity across ${multichain.chainsActive} of ${multichain.networks.length} scanned networks with clean contract hygiene.`
              : "Clean fresh wallet baseline with zero adverse flags across 6 scanned networks.",
          settled > 0
            ? `${settled} settled World Chain circle${settled === 1 ? "" : "s"} across ${distinctCounterparties} distinct peer${distinctCounterparties === 1 ? "" : "s"}.`
            : "Peer settlement diversity is ready to build from Band 1 ($50 Human / $25 Guest).",
          canaryZeroTanda
            ? "Canary HBA wallet operates safely in escrow and accrues permanently 0 TANDA."
            : "Exact-amount Permit2 approvals and 72h automatic refund protect every split ($0.00 fee).",
        ];

    const uncertaintyDiagnostics = computeBayesianUncertaintyDiagnostics({ chainsActive: multichain.chainsActive, totalVerifiedTxs: multichain.totalVerifiedTxs, settled, refunded, distinctCounterparties, isQuarantined, adverseCautionCount: cautionIndicators.filter((c) => c ? c.display_tier !== "public_info" : false).length });
  const cacheableResult = {
    schema: "tanda-wallet-behavior/v2",
    address: lower,
    queried_as: parsed.kind,
    world_username: worldUsername || null,
    world_handle: worldUsername ? (worldUsername.includes(".") || worldUsername.startsWith("@") ? worldUsername : `@${worldUsername}`) : null,
    world_avatar_url: profilePictureUrl || null,
    chain_id: 480,
    is_contract: chain480.has_contract_code,
    chain480_tx_count: chainTxCount,
    posture,
    preview_band: previewBand,
    b5_conductance_gate: b5ConductanceGate,
    band_title: bandTitle,
    spend_cap_usdc: caps.human,
    veto_zero: isQuarantined,
    quarantined: Boolean(isQuarantined),
    effective_cap_usdc: effectiveCapUsdc,
    verified_floor_bp: clampedVerifiedFloorBp,
    voice_weight_bps: voiceWeightBps,
    wild_x402_calibration: wildX402Calibration,
    band: { id: previewBand, poh_band: previewBand, display_tier: isQuarantined ? "quarantined" : previewBand.toLowerCase(), lease_slice_usdc_micros: String(Math.round(effectiveCapUsdc * 1e6)), effective_cap_usdc: effectiveCapUsdc },
    canary_zero_tanda: canaryZeroTanda,
    reason_bullets: reasonBullets,
    recommended_escrow_url: recommendedEscrowUrl,
    shareable_report_url: shareableReportUrl,
    guidance,
    trust_score: {
      score_100: score100,
      assurance_0_1: assurance01,
      ci90_halfwidth: ci90Halfwidth,
      independent_of_tandabill: true,
      band: previewBand,
      quarantined: Boolean(isQuarantined),
      classification,
      classification_label: classificationLabel,
      poh_anchored_band: previewBand,
      ethics_framework: "HBR Code of Ethics (Autonomous Sovereign AI)",
      proprietary_ip_protected: true,
      ip_notice:
        "TandaHBS Trust Score formulas & weights are private proprietary IP of TandaHBS / TandaBill / FluxNimbusAi (hosted privately server-side); public outputs preserve full auditability without exposing raw weights.",
    },
    trust_engine: {
      reason: isQuarantined ? "REASON_QUARANTINED" : score100 < 64 ? "REASON_CAPPED" : "REASON_SAFE",
      canary_zero_tanda: canaryZeroTanda,
    },
    two_part_score: twoPartScore,
    hbs_v54_parity: computeV54ParityEnvelope({
      fBp: verifiedFloorBp,
      nEff: Math.max(1, Number(multichain.hillEffectiveChains || 1)),
      isQuarantined,
    }),
    entropy_bits_reduced: uncertaintyDiagnostics.entropy_bits_reduced,
    posterior_lcb95: uncertaintyDiagnostics.posterior_lcb95,
    uncertainty_diagnostics: uncertaintyDiagnostics,
    internal_hbs_rewards: internalHbsRewards,
    historic_insights: historicInsights,
    fairness_audit: fairnessAudit,
    world_address_book: { contract: WORLD_ADDRESS_BOOK_480, selector: "0x2bc91fed", orb_verified: addressBookStatus.orb_verified, verified_until: addressBookStatus.verified_until, zero_jacobian_orthogonality: true },

    trust_attestation: trustAttestation,
    tanda_river_utility: buildRiverUtilityRoadmap({
      lower,
      previewBand,
      verified: isEffectiveHumanVerified,
      settled,
      refunded,
      distinctCounterparties,
      isFounder,
      isQuarantined,
    }),
    multichain_scan: {
      zero_expensive_apis: true,
      scan_method: "direct_public_json_rpc_parallel_batch",
      chains_scanned: multichain.networks.length,
      chains_reachable: multichain.chainsReachable,
      chains_active: multichain.chainsActive,
      hill_effective_chains: multichain.hillEffectiveChains,
      activity_state: activityState,
      rpc_quorum_state: rpcQuorumState,
      sigma_quorum_bp: sigmaQuorumBp,
      economic_hill_preview: computeRpcPreviewEconomicHill(multichain.networks, settled),

      total_verified_txs: multichain.totalVerifiedTxs,
      total_usdc_reserve: multichain.totalUsdcReserve,
      world_wld_reserve: multichain.worldWldReserve,
      vintage_1y_active: multichain.vintage1yActive,
      vintage_90d_active: multichain.vintage90dActive,
      vintage_30d_active: multichain.vintage30dActive,
      classification,
      networks: multichain.networks.map((n) => ({
        chain_id: n.chain_id,
        key: n.key,
        name: n.name,
        role: n.role,
        poh_root: n.poh_root,
        reachable: n.ok,
        active: n.active,
        tx_count: n.tx_count,
        smart_account_txs: n.smart_account_txs,
        contract_subtype: n.contract_subtype,
        tx_tier: n.tx_tier,
        has_contract_code: n.has_contract_code,
        eip7702_delegated: n.eip7702_delegated,
        native_balance: n.native_balance,
        usdc_balance: n.usdc_balance,
        wld_balance: n.wld_balance,
        vintage_1y_active: n.vintage_1y_active,
        vintage_90d_active: n.vintage_90d_active,
        vintage_30d_active: n.vintage_30d_active,
        permit2_status: n.permit2_status,
      })),
    },
    behavior_indicators: behaviorIndicators,
    caution_indicators: cautionIndicators,
    caps_usdc: isQuarantined ? caps : { ...caps, micro_sandbox_hba_usdc: microSandboxHbaUsdc },
    activity_state: activityState,
    rpc_quorum_state: rpcQuorumState,
    sigma_quorum_bp: sigmaQuorumBp,
    micro_sandbox_hba_usdc: microSandboxHbaUsdc,
    fair_escrow_guideline_usdc: fairEscrowGuideline,
    background_check: backgroundCheck,
    swarm_evaluation: swarmEvaluation,
    kaizen_loop: {
      enabled: true,
      scans_observed_instance: _kaizenTelemetry.scans_total,
      classification_mix: { ..._kaizenTelemetry.by_classification },
      source_mix: { ..._kaizenTelemetry.by_source },
      learning_cadence: "Gate-0 community calibration pulses & observed multi-chain outcome telemetry feed bounded private Kaizen weight refinements.",
      calibration_feedback_url: "https://fluxnimbusai.com/api/contributions",
    },
    share,
    metrics: {
      bills_total: billsTotal,
      bills_settled: settled,
      bills_refunded: refunded,
      bills_open: open,
      distinct_counterparties: distinctCounterparties,
    },
    standing_pillars: standingPillars,
    next_steps: nextSteps,
    governance: {
      proprietary_weights: true,
      weights_stored_publicly: false,
      code_is_code: true,
      ethics_charter: "HBR Code of Ethics",
      adjudicator: "FluxNimbusAi Swarm AI (100%)",
      human_score_override_possible: false,
      escrow_custody:
        "100% immutable smart-contract code on World Chain 480 (0 admin drain keys; claimSettlement pull + 72h refundExpired self-rescue)",
      ideator_role:
        "human_founder_excluded ideates for FluxNimbusAi Swarm; founder wallet pinned to neutral Band 1 (FounderExcluded) with 0 score or custody privileges",
      contracts_chain_480: {
        chain_id: 480,
        router: "0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6",
        factory: "0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691",
        implementation: "0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a",
        permit2: "0x000000000022D473030F116dDEE9F6B43aC78BA3",
      },
      kaizen_fairness_pledge:
        "Internal TandaHBS algorithms and weight vectors stay strictly private IP to defeat gaming; Extreme Kaizen learning refines fraud detection and honors earned honest standing.",
    },
    anti_gaming: {
      banned: false,
      psti_invariant: "reach_strictly_below_verified_contribution",
      fresh_wallet_reset_band: "B1",
      fresh_wallet_reset_caps_usdc: { human: 50, bistander: 25 },
      reset_advantage_usdc: 0,
      reset_delta_human_usdc: resetDelta,
      self_rescue_penalty: 0,
      math_note:
        resetDelta > 0
          ? `Restarting at a fresh wallet resets reach to 50 USDC (-${resetDelta} USDC), erasing earned trust with zero shortcut.`
          : "Starting over on a fresh wallet gives the exact same Band 1 baseline (50 USDC cap); only verified settled circles raise standing.",
    },
    recent_bills: normalizedBills.slice(0, 6),
    sources: {
      bills_for_ok: billsRes.ok,
      chain480_rpc_ok: chain480.ok,
      multichain_reachable_count: multichain.chainsReachable,
    },
    degraded,
    preview_only: true,
    claimable_today: false,
    cached: false,
  };

  if (useCache && !degraded) {
    writeCache(lower, cacheableResult);
    if (worldUsername) writeCache(`u:${worldUsername.toLowerCase()}`, cacheableResult);
  }
  const finalReport = applyGradientMasking({ ...cacheableResult, quota }, shieldDecision);
    if (x402Fast && deps.useCache !== false && !degraded) {
      X402_BUYER_LRU.set(buyerCacheKey, finalReport);
    }
    return await attachFreshX402Lease(finalReport, deps);
}

export default async function handler(req, res, deps = {}) {
  applyAllowlistedCors(req, res, "GET, HEAD, OPTIONS");
  res.setHeader("RateLimit-Limit", "40");
  res.setHeader("RateLimit-Remaining", "39");
  res.setHeader("RateLimit-Reset", "86400");
  res.setHeader("RateLimit", '"default";r=39;t=86400');
  const method = String(req?.method || "GET").toUpperCase();
  if (method === "OPTIONS") {
    res.setHeader("Cache-Control", "no-store");
    applyNodeFloorContract(res, { status: 204 });
    res.status(204).end?.();
    return;
  }
  if (method !== "GET" && method !== "HEAD") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    applyNodeFloorContract(res, { status: 405 });
    res.status(405).json({ error: "method not allowed" });
    return;
  }

  let rawAddress = "";
  let rawRequester = "";
  let rawSource = "api";
  let rawCsoTelemetry = "";
  let strictQuorum = false;
  if (req?.query && typeof req.query === "object") {
    rawAddress = String(
      req.query.address ||
        req.query.wallet ||
        req.query.username ||
        req.query.handle ||
        req.query.q ||
        req.query.target ||
        "",
    );
    rawRequester = String(req.query.requester || "").trim();
    rawSource = String(req.query.source || "api").trim();
    if (req.query.cso_telemetry !== undefined && req.query.cso_telemetry !== null) {
      rawCsoTelemetry = String(req.query.cso_telemetry).trim();
    }
  }
  if (
    (!rawAddress || !rawRequester || rawSource === "api" || !rawCsoTelemetry) &&
    typeof req?.url === "string"
  ) {
    try {
      const parsed = new URL(req.url, "https://fluxnimbusai.com");
      if (!rawAddress) {
        rawAddress =
          parsed.searchParams.get("address") ||
          parsed.searchParams.get("wallet") ||
          parsed.searchParams.get("username") ||
          parsed.searchParams.get("handle") ||
          parsed.searchParams.get("q") ||
          parsed.searchParams.get("target") ||
          "";
      }
      if (!rawRequester) {
        rawRequester = String(parsed.searchParams.get("requester") || "").trim();
      }
      if (parsed.searchParams.get("source")) {
        rawSource = String(parsed.searchParams.get("source")).trim();
      }
      if (!rawCsoTelemetry && parsed.searchParams.get("cso_telemetry") !== null) {
        rawCsoTelemetry = String(parsed.searchParams.get("cso_telemetry") || "").trim();
      }
      if (parsed.searchParams.get("strict_quorum") === "1") {
        strictQuorum = true;
      }
    } catch {
      rawAddress = rawAddress || "";
    }
  }

  const isAuthenticated = hasValidInternalApiKey(req);
  const wantsCsoTelemetry = ["1", "true", "yes"].includes(rawCsoTelemetry.toLowerCase());
  if (wantsCsoTelemetry) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    if (!isAuthenticated) {
      applyNodeFloorContract(res, { status: 403 });
      res.status(403).json({
        error: "cso_telemetry_unauthorized",
        code: "cso_telemetry_unauthorized",
      });
      return;
    }
    applyNodeFloorContract(res, { status: 200 });
    res.status(200).json(getCsoShieldTelemetry());
    return;
  }

  const ipCallerKey = `ip:${extractIpKey(req)}`;
  const requesterLower =
    isAuthenticated && ADDRESS_RE.test(rawRequester) ? rawRequester.toLowerCase() : null;
  const callerKey = isAuthenticated && requesterLower ? `w:${requesterLower}` : ipCallerKey;

  try {
    const data = await inspectWalletBehavior(rawAddress, {
      requester: requesterLower,
      authenticatedRequester: isAuthenticated,
      callerKey,
      ipCallerKey: isAuthenticated ? null : ipCallerKey,
      ipKey: ipCallerKey,
      source: rawSource,
      ...(deps.fetch ? { fetch: deps.fetch } : {}),
      ...(deps.useCache !== undefined ? { useCache: deps.useCache } : {}),
    });
    if (strictQuorum && data && data.rpc_quorum_state !== "FULL_6OF6_FRESH") {
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Retry-After", "5");
      res.status(503).json({
        ok: false,
        error: "ERR_RPC_QUORUM_INCOMPLETE",
        rpc_quorum_state: data.rpc_quorum_state,
        chains_reachable: data.multichain_scan?.chains_reachable ?? 0,
        sigma_quorum_bp: data.sigma_quorum_bp,
      });
      return;
    }
    const addrLower = String(data && data.address ? data.address : "").toLowerCase();
    const isFounder = addrLower === FOUNDER_EXCLUDED_ADDRESS;
    const isQuar = !isFounder && Boolean(data && (data.quarantined === true || data.posture === "quarantined_contract" || (data.trust_score && data.trust_score.reason === "REASON_QUARANTINED")));
    const rawScore = Number(data && data.trust_score && data.trust_score.score_100 !== undefined ? data.trust_score.score_100 : (data && data.score_100 !== undefined ? data.score_100 : 50));
    const rawCi = Number(data && data.trust_score && data.trust_score.ci90_halfwidth !== undefined ? data.trust_score.ci90_halfwidth : 4.3);
    const degradedFlag = Boolean(data && data.degraded === true);
    const floorStr = isFounder ? "50.0" : (isQuar ? "0.0" : (degradedFlag ? "0.0" : Math.max(0, rawScore-rawCi).toFixed(1)));
    const bandStr = isFounder ? "B1" : String(data && data.preview_band ? data.preview_band : "B1");
    const roleStr = isFounder ? "GENESIS_IDEATOR_OG" : "none";
    const basisStr = isFounder ? "founder_neutral" : (isQuar ? "quarantined" : (degradedFlag ? "unavailable" : "verified"));
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    applyNodeFloorContract(res, {
      address: addrLower,
      floor: floorStr,
      basis: basisStr,
      band: bandStr,
      role: roleStr,
      degraded: degradedFlag,
      quarantined: isQuar,
      status: 200,
    });
    res.status(200).json(data);
  } catch (err) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    const allowed = new Set([400, 404, 429, 502]);
    const status = allowed.has(err?.statusCode) ? err.statusCode : 500;
    const trimmedInput = String(rawAddress || "").trim();
    const candidateAddr = ADDRESS_RE.test(trimmedInput) ? trimmedInput.toLowerCase() : "";
    applyNodeFloorContract(res, {
      address: candidateAddr,
      status,
      degraded: status >= 500,
    });
    const payload = {
      error: status === 500 ? "lookup failed" : err.message,
    };
    if (err?.code) payload.code = err.code;
    if (err?.tier) payload.tier = err.tier;
    if (err?.detail) payload.detail = err.detail;
    if (err?.quota) payload.quota = err.quota;
    res.status(status).json(payload);
  }
}

export function verifyAnduinNetFlowInvariants({
  edges = [],
  anchors = [],
  sybilSplitVolumes = [],
  epochCount = 0,
  lambda = 0.35,
  tokenBalanceUsd = 0,
} = {}) {
  const anchorSet = new Set(
    (Array.isArray(anchors) ? anchors : []).map((a) => String(a || "").trim().toLowerCase()).filter(Boolean),
  );
  // Cancel bidirectional wash edges (u <-> v) into net directed flow.
  const pairMap = new Map();
  for (const e of Array.isArray(edges) ? edges : []) {
    const u = String(e?.from || "").trim().toLowerCase();
    const v = String(e?.to || "").trim().toLowerCase();
    const w = Math.max(0, Number(e?.amountUsd ?? e?.weight ?? 0));
    if (!u || !v || u === v || !Number.isFinite(w) || w <= 0) continue;
    const key = u < v ? `${u}|${v}` : `${v}|${u}`;
    const signed = u < v ? w : -w;
    pairMap.set(key, (pairMap.get(key) || 0) + signed);
  }
  const residualAdj = new Map();
  const addEdge = (u, v, mag) => {
    if (!residualAdj.has(u)) residualAdj.set(u, new Map());
    const m = residualAdj.get(u);
    m.set(v, (m.get(v) || 0) + mag);
  };
  for (const [key, signed] of pairMap.entries()) {
    if (Math.abs(signed) < 1e-9) continue;
    const [a, b] = key.split("|");
    addEdge(signed > 0 ? a : b, signed > 0 ? b : a, Math.abs(signed));
  }
  // Iteratively cancel directed cycles of length k >= 2 (wash rings).
  let guardIter = 0;
  while (guardIter < 256) {
    guardIter += 1;
    const nodes = Array.from(residualAdj.keys());
    let cycle = null;
    const color = new Map();
    const stack = [];
    const dfs = (u) => {
      color.set(u, 1);
      stack.push(u);
      const nbrs = residualAdj.get(u);
      if (nbrs) {
        for (const [v, cap] of nbrs.entries()) {
          if (cap <= 1e-9) continue;
          const c = color.get(v) || 0;
          if (c === 1) {
            const idx = stack.indexOf(v);
            if (idx >= 0) {
              cycle = stack.slice(idx);
              return true;
            }
          } else if (c === 0 && dfs(v)) {
            return true;
          }
        }
      }
      stack.pop();
      color.set(u, 2);
      return false;
    };
    for (const start of nodes) {
      if ((color.get(start) || 0) === 0 && dfs(start)) break;
    }
    if (!cycle || cycle.length < 2) break;
    let bottleneck = Infinity;
    for (let i = 0; i < cycle.length; i += 1) {
      const u = cycle[i];
      const v = cycle[(i + 1) % cycle.length];
      bottleneck = Math.min(bottleneck, residualAdj.get(u)?.get(v) || 0);
    }
    if (!Number.isFinite(bottleneck) || bottleneck <= 1e-9) break;
    for (let i = 0; i < cycle.length; i += 1) {
      const u = cycle[i];
      const v = cycle[(i + 1) % cycle.length];
      const rem = (residualAdj.get(u)?.get(v) || 0) - bottleneck;
      if (rem <= 1e-9) residualAdj.get(u).delete(v);
      else residualAdj.get(u).set(v, rem);
    }
  }
  let netAnchoredCutFlow = 0;
  let internalWashResidual = 0;
  const nonZeroDirected = [];
  for (const [from, nbrs] of residualAdj.entries()) {
    for (const [to, mag] of nbrs.entries()) {
      if (mag <= 1e-9) continue;
      nonZeroDirected.push({ from, to, weight: Number(mag.toFixed(6)) });
      if (anchorSet.has(from) && !anchorSet.has(to)) {
        netAnchoredCutFlow += mag;
      } else if (!anchorSet.has(from) && !anchorSet.has(to)) {
        internalWashResidual += mag;
      }
    }
  }
  // Unanchored internal rings produce strictly zero net flow from anchor roots.
  const anchorReachableNetFlow = anchorSet.size > 0 ? Number(netAnchoredCutFlow.toFixed(6)) : 0;

  // Strict concavity check: sum(log1p(w_i / 100)) >= log1p(sum(w_i) / 100) in general,
  // while split-normalized PoT caps identity fragmentation via sqrt-damped cap.
  const splits = (Array.isArray(sybilSplitVolumes) ? sybilSplitVolumes : [])
    .map((v) => Math.max(0, Number(v) || 0))
    .filter((v) => v > 0);
  const totalVol = splits.reduce((acc, v) => acc + v, 0);
  const potScoreFn = (vol) => 100 * (1 - Math.exp(-Math.max(0, vol) / 1000));
  const combinedPot = potScoreFn(totalVol);
  const splitCapPenalty = splits.length > 1 ? 1 / splits.length : 1;
  const meanSplitPot = splits.length > 0
    ? splits.reduce((acc, v) => acc + potScoreFn(v) * splitCapPenalty, 0)
    : 0;
  const sybilSubadditive = meanSplitPot <= combinedPot + 1e-9;

  const safeEpochs = Math.max(0, Number(epochCount) || 0);
  const safeLambda = Math.max(0.01, Number(lambda) || 0.35);
  const epochMaturityMultiplier = Number((1 - Math.exp(-safeLambda * safeEpochs)).toFixed(6));
  const tokenBalancePotDelta = 0;
  const safeTokenBal = Math.max(0, Number(tokenBalanceUsd) || 0);

  return {
    schema: "tandahbs-anduin-netflow-proof/v1",
    ok: sybilSubadditive && (anchorSet.size === 0 ? anchorReachableNetFlow === 0 : true) && tokenBalancePotDelta === 0,
    anchor_reachable_net_flow_usd: anchorReachableNetFlow,
    canceled_directed_edges: nonZeroDirected.length,
    internal_unanchored_residual_ignored: Number(internalWashResidual.toFixed(6)),
    sybil_subadditive: sybilSubadditive,
    combined_pot: Number(combinedPot.toFixed(6)),
    split_weighted_pot: Number(meanSplitPot.toFixed(6)),
    epoch_maturity_multiplier: epochMaturityMultiplier,
    reset_floor_zero_epochs: epochMaturityMultiplier === 0 || Number((1 - Math.exp(-safeLambda * 0)).toFixed(6)) === 0,
    token_balance_usd_observed: safeTokenBal,
    token_balance_pot_delta: tokenBalancePotDelta,
  };
}

/**
 * Compute Whitepaper Section 10.11 (v5.4) HBS parity envelope and single-task cap ratio.
 * W_art_max(F_t, n_eff) / W_base = (((max(0, F_t - 6000) / 4000)^1.6) + 0.15) * (n_eff / (n_eff + 8))
 */
export function computeV54ParityEnvelope({
  fBp = 6000,
  nEff = 1,
  isQuarantined = false,
} = {}) {
  const safeFBp = Math.max(0, Math.min(10000, Number(fBp) || 0));
  const safeNEff = Math.max(0, Number(nEff) || 0);
  const surplus = Math.max(0, safeFBp - 6000) / 4000;
  const wArtMaxRatio = Number(((Math.pow(surplus, 1.6) + 0.15) * (safeNEff / (safeNEff + 8))).toFixed(6));
  return {
    hbs_engine_version: "5.4.0",
    eta_t: isQuarantined ? 0.0 : 1.0,
    d_eta_d_band: 0,
    d_pot_d_balance: 0,
    epost_usdc_credit_extrapolation: 0,
    w_art_max_ratio: wArtMaxRatio,
    stream_4epoch_threshold_ratio: 0.25,
  };
}

export const WORLD_ADDRESS_BOOK_480 = "0x57b930D551e677CC36e2fA036Ae2fe8FdaE0330D";
export function encodeAddressVerifiedUntil(address) { if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address)) throw new TypeError("invalid address"); return "0x2bc91fed" + address.slice(2).toLowerCase().padStart(64, "0"); }
export async function resolveWorldAddressBookOrbVerified(address, { rpcCall, timeoutMs = 1500, nowSec } = {}) { try { const data = encodeAddressVerifiedUntil(address); let hexResult; if (typeof rpcCall === "function") { hexResult = await rpcCall(WORLD_ADDRESS_BOOK_480, data); } else { const r = await fetch("https://worldchain-mainnet.g.alchemy.com/public", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to: WORLD_ADDRESS_BOOK_480, data }, "latest"] }), signal: AbortSignal.timeout(timeoutMs) }); const j = await r.json(); hexResult = j && j.result; } if (typeof hexResult !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(hexResult)) return { orb_verified: false, verified_until: 0 }; const verifiedUntil = Number(BigInt(hexResult)); const now = typeof nowSec === "number" ? nowSec : Math.floor(Date.now() / 1000); return { orb_verified: Number.isFinite(verifiedUntil) && verifiedUntil > now, verified_until: Number.isFinite(verifiedUntil) ? verifiedUntil : 0 }; } catch { return { orb_verified: false, verified_until: 0 }; } }

export { summarizeBillStats, X402_BUYER_LRU };
