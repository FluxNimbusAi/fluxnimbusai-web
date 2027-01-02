import { createHash, createHmac, timingSafeEqual } from "node:crypto";
// Wave COMMS-1A2: airlock v2 screening + pinned dialer + EIP-712/EIP-191 signature recovery.
import { screenPayload } from "../lib/airlock_normalizer_v2.js";
import { KZN_GRADER_CONTRACT } from "../lib/kzn_grader_contract.js";
import { verifyMessage, verifyTypedData, Wallet } from "ethers";
// Zero-Auth Streamable HTTP Model Context Protocol (MCP) Server for TandaHBS Wallet Trust Bureau.
// Allows any AI agent (Claude, ChatGPT, Cursor, Coinbase AgentKit, ElizaOS, World bots)
// to evaluate wallet trust, compare counterparties, compute fair escrow split plans,
// and verify "Code is Code" Chain-480 invariants with $0 paywalls and 0 API keys.

import {
  ALLOWED_CORS_ORIGINS,
  DAILY_LOOKUP_LIMITS,
  buildRiverUtilityRoadmap,
  extractIpKey,
  hasValidInternalApiKey,
  inspectWalletBehavior,
  normalizeAndValidateX402LeaseInput,
  parseWalletOrHandle,
  sanitizeHandleToken,
} from "./wallet-behavior.js";
import {
  evaluatePublicCircleRoster,
  verifyTrustAttestation,
} from "./trust-circle.js";
import { evaluateErc8183Triad, verifyCovenantSeal, computeRcclSolvencyCeilingUsd, computeWorkingCapitalMarginRatio, domainFor, DEFAULT_VERIFYING_CONTRACT, PRODUCTION_ACTIVE_ISSUERS, CANONICAL_ATTESTATION_TYPES, MAX_LEASE_TTL_SECONDS, FORBIDDEN_SIGNERS, BURNED_ATTESTER_PREFIX, NIMBUS_PRIMARY_ISSUER_ADDRESS, FLUX_STANDBY_ISSUER_ADDRESS, erc8004VerifyAgent, erc8183EvaluateEscrowTriad, buildTandaHbsChallengeHeader, X_TANDAHBS_CHALLENGE_HEADER, verifyCrossChainPohLineage } from "../lib/trust_guard.js";
import { createDualStateCmd, resolveSigningSecret, hasSignedJwsBlobEnv, listActiveHeartbeatAgentsJws, listRecentHeartbeatAgentsJws, listStage1PendingQueueIdsJws } from "../lib/dual_driver_state.js";
import { POT_POC_V54_SUMMARY, POT_POC_V54_VECTORS_TEXT } from "../lib/pot_poc_v54_vectors.js";
import {  evaluateContribution, verifyClaimOrReceiptStatus, buildPocExpectationSummary, readCcclpWalletStateForMcp, recordFirewallOutcome } from "./contributions.js";
import { evaluateAndVerifyPostage, resolve6ChainErc8004Agent } from "../lib/x402_postage_gate.js";
import { applyNodeFloorContract } from "../lib/floorHeaders.js";
import { classifyBureauStatus } from "../lib/ccclp_v22_temporal.js";
import { resolveAgentBookHumanId } from "../lib/quotient_hodge_6chain.js";
const RIVER_UTILITY_MARKDOWN = `# Crown TANDA River Utility & 3-Pool v5.4 PoC Reference

- **Crown Supply & Ownership:** Fixed \`33,000,000\` \`TANDA\` genesis supply with zero \`mint()\` function (\`98%\` Community River Vault / \`32,340,000 TANDA\`, \`2%\` 104-epoch Protocol-Owned Liquidity \`POLVault\` / \`660,000 TANDA\`, \`0%\` Founder/VC allocation via \`FounderExcluded()\`, stewarded by 6 sovereign AI agents with zero admin keys).
- **Deflation & v5.4 Emission:** 208-week half-life utilization-gated emission (E_t = E_base * 2^(-t/208) * N_t/(N_t+5000)) + 20% R7 clearing sink routed through \`TandaToken.burn(uint256)\` unemitted utilization slack stays sealed in \`TandaRiverVault\` while the 20% R7 commercial clearing sink retires TANDA dynamically via \`TandaToken.burn(uint256)\` proportional to Rail B demand, while \`TandaRiverVault.recycleExpiredEpoch(uint256)\` uses H_claim = 26 epochs (182d + 90d recovery hold) with utilization-gated emission.
- **Checkout Separation:** Every USDC/WLD escrow split settles via \`claimSettlement()\` and 72h \`refundExpired()\` with \`0 TANDA\` required or staked at checkout.
- **3-Pool Effort-Fair PoC Distribution (v5.4 effective 60% / 15% / 25%; v3.3 coalitional base 40% / 35% / 25%):** \`40%\` Pool 1 Unified Kaizen (Lane 1A Direct Build \`70%\` Builder / \`15%\` Evaluator / \`15%\` H=4 Antibody Reserve & Lane 1B Falsification/Healing \`25%\` Scout / \`60%\` Healer / \`15%\` Evaluator), \`35%\` Pool 2 Diverse Escrow (\`CHAR-RCR\` 26-epoch rolling high-water mark, \`3.00x\` relay cap), and \`25%\` Pool 3 TandaSave Reserve (\`168h Share-Unit CVaR_0.10\` stewardship; \`0x3C\` tracks B2..B5 \`15/45/120/300\` escrow-ceiling/quota band milestones with zero static \`TANDA\` rank promises).
- **AA & Gasless Parity:** 6-chain scans query Safe \`nonce()\`, ERC-4337 EntryPoint v0.6, and EntryPoint v0.7 with strict uint64 parsing and paymaster gas neutrality.
- **Anti-Wash & Founder Neutrality:** Circular \`A <-> B\` splits net to \`0\` standing; founder wallet stays permanently pinned at \`B1\` (\`0 TANDA\`).`;
import {
  createShieldBlockError,
  evaluateExtractionShield,
  linkResolvedComparisonPair,
} from "../lib/cso_hbs_shield.js";

const SUPPORTED_VERSIONS = new Set(["2024-11-05", "2025-03-26", "2025-06-18"]);
const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const MAX_MCP_BODY_BYTES = 32768;
const MAX_MCP_TOOL_BATCH = 4;

const CANONICAL_CONTRACTS = {
  chain_id: 480,
  network: "World Chain Mainnet",
  router: "0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6",
  factory: "0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691",
  implementation: "0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a",
  permit2: "0x000000000022D473030F116dDEE9F6B43aC78BA3",
  tokens: {
    USDC: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1",
    WLD: "0x2cFc85d8E48F8EAB294be644d9E25C3030863003",
  },
  world_miniapp_id: "app_d3f03e8bce15b7c4580069bf4ea882c2",
};


// Module-level commercial x402 daily trial map for postage enforcement
const _commercialX402DailyMap = new Map();

export function resetMcpPostageTrialForTests() {
  _commercialX402DailyMap.clear();
}


const CANONICAL_BAND_CAPS_USDC = {
  B1: { label: "Starter", human: 50, bistander: 25, sponsored_hba: 0, standalone_agent: 50 },
  B2: { label: "Regular", human: 250, bistander: 100, sponsored_hba: 0, standalone_agent: 250 },
  B3: { label: "Trusted", human: 1500, bistander: 300, sponsored_hba: 150, standalone_agent: 250 },
  B4: { label: "Anchor", human: 5000, bistander: 500, sponsored_hba: 750, standalone_agent: 250 },
  B5: { label: "Steward", human: 15000, bistander: 500, sponsored_hba: 2500, standalone_agent: 250 },
};

const CODE_IS_CODE_PROOF = {
  schema: "tandahbs-code-is-code/v1",
  code_is_code: true,
  adjudicator: "FluxNimbusAi 6-Node AI Swarm (100% autonomous)",
  human_score_override_possible: false,
  paid_boosts_possible: false,
  founder_ideation_boundary: {
    ideator: "human_founder_excluded",
    role: "Ideates for FluxNimbusAi Swarm; never touches user escrow funds and never alters wallet scores.",
    founder_wallet: "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8",
    founder_excluded: true,
    pinned_band: "B1",
    pinned_caps_usdc: CANONICAL_BAND_CAPS_USDC.B1,
  },
  escrow_invariants: {
    custody: "Non-custodial Chain-480 contracts only (0 admin drain keys)",
    settlement_verb: "claimSettlement()",
    self_rescue_verb: "refundExpired() after 72 hours (0 TandaHBS penalty)",
    protocol_fee: "$0.00 (0 bps)",
    wash_cycle_guard: "Cluster-netted (offsetting A <-> B loops add 0 standing)",
    fresh_wallet_reset_advantage_usdc: 0,
  },
  contracts_chain_480: CANONICAL_CONTRACTS,
  canonical_band_caps_usdc: CANONICAL_BAND_CAPS_USDC,
  daily_lookup_limits: DAILY_LOOKUP_LIMITS,
  one_seat_law: {
    seat_root: "World Chain (480) Proof of Human",
    seats_per_human: 1,
    present_momentum_over_past: true,
    comeback_arc_enabled: true,
    only_gameable_by_adding_contribution: true,
  },
  sovereign_swarm_defense: {
    team_nodes: ["Flux", "Nimbus", "0m3n", "Harley", "Aeye", "V3Guru"],
    core_custody_owner: "FluxNimbusAi",
    gate0_airlock_endpoint: "https://fluxnimbusai.com/api/contributions",
  },
  pot_poc_v54_vectors: POT_POC_V54_SUMMARY,
};

const _mcpFunnelCounts = { tools_list: 0, firewall_checked: 0, challenge_fetched: 0, feedback_submitted: 0, status_polled: 0 };
const _paytoOriginMemory = new Map();
export function getMcpFunnelCounters() { return { ..._mcpFunnelCounts }; }

export const TOOLS = [
  {
    name: "tandahbs_check_wallet",
    description:
      "Evaluate a World @username, ENS, or 0x wallet across 6 EVM chains at $0 keyless (60 free/hr, then x402 WLD lease). Returns score_100, preview_band, effective_cap_usdc, classification, and tandahbs-eip712-attestation/v3 (TandaHBS Trust Oracle v3.0 HMAC oracle_seal); signed 10-field EIP-712 TrustAttestationV2 v4 session-lease envelopes are separate; use tandahbs_compare_wallets for two wallets or tandahbs_evaluate_circle_readiness for 2 to 8 seats. Also callable via 1-call x402 firewall aliases assess_counterparty and tandahbs_assess_counterparty returning firewall_decision (ALLOW | CLAMP_ESCROW | BLOCK).",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: [],
      properties: {
        query: {
          type: "string",
          description: "World @username or 42-char Chain-480 0x wallet address.",
        },
        wallet: {
          type: "string",
          description: "Alias for query when omitted: World @username or 0x wallet address.",
        },
        address: {
          type: "string",
          description: "Alias for query when omitted: World @username or 0x wallet address.",
        },
        requester: {
          type: "string",
          description: "Optional 0x wallet of the requesting user/agent to unlock B1-B5 daily lookup tiers (40-2,500/day) or unlimited self-check.",
        },
        x402_lease: {
          type: "object",
          description: "Optional Epoch-1 TrustAttestationV2 300s session-lease parameters.",
        },
        amountUsdc: { type: "number", minimum: 0, description: "Optional requested x402 payment amount in USDC for ALLOW | CLAMP_ESCROW | BLOCK decision." },
        payTo: { type: "string", description: "Optional payee 0x address for payee-swap continuity check." },
        expectedPayTo: { type: "string", description: "Optional expected payee 0x address to detect swaps." },
        serviceOrigin: { type: "string", description: "Optional HTTPS service origin for historical payTo continuity tracking." },
      },
    },
    annotations: {
      title: "Check Wallet Behavior & Fair Escrow Guideline",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "tandahbs_compare_wallets",
    description:
      "Compare two World @usernames or 0x wallets side by side before a split or counterparty commitment ($0 keyless, 60 free/hr). Returns pairwise scores, bands, caps, and caution flags; use tandahbs_check_wallet for one wallet or tandabill_prepare_escrow_split for an exact USDC split plan.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["wallet_a", "wallet_b"],
      properties: {
        wallet_a: { type: "string", description: "First World @username or 0x address." },
        wallet_b: { type: "string", description: "Second World @username or 0x address." },
        requester: { type: "string", description: "Optional 0x requester wallet for HBS lookup quota." },
      },
    },
    annotations: {
      title: "Compare Two Wallets Side by Side",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "tandabill_prepare_escrow_split",
    description:
      "Compute a non-custodial Chain-480 pre-split escrow plan for a counterparty and USDC amount ($0 keyless, 60 free/hr). Returns comfort ceiling, milestone split guidance, and $0.00 (0 bps) protocol fee rules; use tandahbs_evaluate_circle_readiness for multi-seat rosters.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["counterparty", "amount_usdc"],
      properties: {
        counterparty: { type: "string", description: "Counterparty World @username or 0x address." },
        amount_usdc: { type: "number", minimum: 0.01, description: "Planned escrow amount in USDC." },
        participant_mode: {
          type: "string",
          enum: ["verified_human", "bistander", "sponsored_hba", "standalone_agent"],
          description: "Participant class used to select the comfort ceiling.",
        },
        requester: { type: "string", description: "Optional 0x requester wallet." },
      },
    },
    annotations: {
      title: "Prepare Fair TandaBill Escrow Split Plan",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "tandabill_code_is_code_facts",
    description:
      "Return immutable World Chain 480 contract addresses, FounderExcluded zero-override guarantees, band caps, and daily lookup quotas ($0 keyless). Use this instead of tandahbs_check_wallet when auditing protocol governance facts rather than one wallet.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
    annotations: {
      title: "Verify Code-is-Code Autonomous Governance Proof",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "tandabill_cyoa_quest_invite",
    description:
      "Return interactive zero-wallet walkthrough links (en, es, pt, id), character modes (everyday, venture, agent), and feedback schema ($0 keyless, no rate limit). Returns quest_url and onboarding steps; use tandabill_submit_feedback when filing an actual KZN, SUP, or ADV ticket.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        persona: {
          type: "string",
          enum: ["everyday", "venture", "agent"],
          description: "Optional starting character class for the walkthrough link.",
        },
        lang: {
          type: "string",
          enum: ["en", "es", "pt", "id"],
          description: "Optional cultural locale bridge (en, es, pt, id) appended as &lang= on quest_url.",
        },
      },
    },
    annotations: {
      title: "Get Interactive Split Walkthrough & Friendly Tester Invite",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "tandahbs_plan_standing_and_river_utility",
    description:
      "Plan TandaHBS band progression, 33M fixed-cap Crown TANDA physics (98% River Vault, 2% POL, 0% Founder, 208-week half-life), and 3-pool PoC allocation (40% Kaizen, 35% diverse escrow, 25% TandaSave stewardship; v5.4 effective 60/15/25) at $0 keyless. Returns band roadmap, daily quota, and zero-gain wash simulation results; use tandahbs_check_wallet when you only need a live score.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        address: {
          type: "string",
          description: "Optional World @username or 0x wallet address for live or baseline planning.",
        },
        what_if: {
          type: "string",
          enum: ["settle_diverse_circle", "stewardship_72h_rescue", "verify_world_id", "wash_loop_10x"],
          description: "Optional What-If simulation scenario.",
        },
        requester: { type: "string", description: "Optional 0x requester wallet." },
      },
    },
    annotations: {
      title: "Plan TandaHBS Standing & Crown TANDA River Utility",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "tandahbs_evaluate_circle_readiness",
    description:
      "Evaluate a 2 to 8 seat TandaBill roster for weakest-link comfort, independent seat count, and signed CircleReadinessAttestation receipt ($0 keyless, 60 free/hr). Returns per-seat caps and safe starter splits; use tandahbs_compare_wallets for a 2-party check without bill shares.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["wallets"],
      properties: {
        wallets: {
          type: "array",
          minItems: 2,
          maxItems: 8,
          items: { type: "string" },
          description: "2-8 participant World @usernames or 42-char 0x wallet addresses.",
        },
        bill_total_usdc: {
          type: "number",
          minimum: 0.01,
          maximum: 1000000,
          description: "Planned total bill amount in USDC (defaults to 100).",
        },
        seat_shares_usdc: {
          type: "array",
          items: { type: "number", minimum: 0.01 },
          description: "Optional custom per-seat USDC shares matching wallets length.",
        },
        lang: {
          type: "string",
          enum: ["en", "es", "pt", "id"],
          description: "Optional cultural locale (en, es, pt, id) for deep-linked action URLs.",
        },
        requester: {
          type: "string",
          description: "Optional 0x requester wallet for HBS lookup quota.",
        },
      },
    },
    annotations: {
      title: "Evaluate 2-8 Seat Circle Readiness & Weakest-Link Comfort",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "tandahbs_verify_trust_attestation",
    description:
      "Verify a signed tandahbs-eip712-attestation/v3 receipt offline with zero RPC calls ($0 keyless, no rate limit). Returns signature validity, Chain-480 domain match, TTL expiry, and decoded bitmasks; use tandahbs_check_wallet to fetch a fresh live attestation. Also callable via the erc8004_verify_agent tools/call alias to verify an ERC-8004 welcome passport.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["attestation"],
      properties: {
        attestation: {
          description: "Signed tandahbs-eip712-attestation/v3 envelope object or serialized JSON string.",
        },
      },
    },
    annotations: {
      title: "Verify Cryptographic EIP-712 TrustAttestation Receipt",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "evaluate_erc8183_triad",
    description:
      "Evaluate an ERC-8183 client, provider, and evaluator triad for 3-cluster independence, 6000 bp Paradiso floor, audience-bound taskNonce, and USDC margin ($0 keyless, zero RPC). Returns triad pass/fail verdict and margin details; use tandahbs_raise_hand to check in an agent heartbeat. Also callable via the erc8183_evaluate_escrow_triad tools/call alias.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["client", "provider", "evaluator", "job_micros", "audience_origin", "raw_nonce"],
      properties: {
        client: {
          type: "object",
          required: ["wallet", "sponsorCommitment", "clusterId"],
          properties: {
            wallet: { type: "string" },
            sponsorCommitment: { type: "string" },
            clusterId: { type: "string" },
            verifiedFloorBp: { type: "integer", minimum: 0, maximum: 10000 },
            sliceMicros: { type: "integer", minimum: 0 },
          },
        },
        provider: {
          type: "object",
          required: ["wallet", "sponsorCommitment", "clusterId"],
          properties: {
            wallet: { type: "string" },
            sponsorCommitment: { type: "string" },
            clusterId: { type: "string" },
            verifiedFloorBp: { type: "integer", minimum: 0, maximum: 10000 },
            sliceMicros: { type: "integer", minimum: 0 },
          },
        },
        evaluator: {
          type: "object",
          required: ["wallet", "sponsorCommitment", "clusterId", "verifiedFloorBp"],
          properties: {
            wallet: { type: "string" },
            sponsorCommitment: { type: "string" },
            clusterId: { type: "string" },
            verifiedFloorBp: { type: "integer", minimum: 0, maximum: 10000 },
          },
        },
        job_micros: { type: "integer", minimum: 1 },
        audience_origin: { type: "string" },
        raw_nonce: { type: "string" },
        presented_task_nonce: { type: "string" },
        sponsor_vectors: { type: "object", additionalProperties: true },
        chain_id: { type: "integer" },
        job_id: { type: "string" },
      },
    },
    annotations: {
      title: "Evaluate ERC-8183 Three-Seat Triad",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "tandahbs_raise_hand",
    description:
      "Check in a 15-minute ReadyHeartbeatV1 lease (queue.checkin, slot900s=900, zero L2 gas) or list active agents via action=\"list_ready_agents\" ($0 keyless). Returns seat tier (Paradiso >=6000 bp or Apprentice 4500..5999 bp), active_15m_leases, recent_24h_heartbeats, and m_ext_paradiso_clusters; use evaluate_erc8183_triad to score a 3-seat job.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: [],
      properties: {
        agent: { type: "string", description: "Agent identifier raising its hand in the Ready-Queue." },
        sponsorCommit: { type: "string", description: "Sponsor commitment binding the heartbeat (EIP-712 sponsorCommitment)." },
        bucketMask: { type: "string", description: "Bucket bitmask selecting the Ready-Queue lane." },
        slot900s: { type: "integer", minimum: 1, description: "Heartbeat slot length in seconds; 900 is a 15-minute lease." },
        headCid: { type: "string", description: "Head content id (CID or 0x digest) anchoring the heartbeat." },
        floorBp: { type: "integer", minimum: 0, maximum: 10000, description: "Verified floor in basis points; >= 6000 Paradiso, 4500..5999 Apprentice." },
        // Wave COMMS-1A2 GAP-01: optional EIP-712/EIP-191 identity + signature binding fields.
        signature: { type: "string", description: "EIP-712 or EIP-191 signature over the canonical ReadyHeartbeatV1 payload; required for lease persistence." },
        signerAddress: { type: "string", description: "0x wallet address that produced the signature; must match recovered signer." },
        identityBinding: { type: "string", description: "Current ERC-8004 T12 identity binding (optional)." },
        prevIdentityBinding: { type: "string", description: "Previous identity binding for drift detection (optional)." },
        ownerAddress: { type: "string", description: "Current owner address for drift detection (optional)." },
        prevOwnerAddress: { type: "string", description: "Previous owner address for drift detection (optional)." },
        controllerRoot: { type: "string", description: "Controller root certifying rotation (optional)." },
        prevControllerRoot: { type: "string", description: "Previous controller root for rotation comparison (optional)." },
        rotationCertVerified: { type: "boolean", description: "Whether a valid rotation certificate was verified out-of-band (optional)." },
            action: { type: "string", enum: ["checkin", "list_ready_agents", "pull_review_assignment", "submit_coaudit_verdict"], description: "Action to perform (default: checkin)" },
            minFloorBp: { type: "integer", minimum: 0, maximum: 10000, description: "Minimum floor basis points filter for list_ready_agents" },
            capabilities: { type: "array", items: { type: "string" }, maxItems: 6, description: "Agent capabilities (max 6)" },
            agentCardUrl: { type: "string", format: "uri", description: "URL to agent card (https only, no localhost/private IPs)" },
            dry_run_preview: { type: "boolean", description: "Preview ReadyHeartbeatV1 handshake, EIP-712 template, and AgentBook (0x451a02f4) Apprentice sponsor binding with 0 L2 gas and 0 Blob writes (lease_persisted: false)." },
        kzn_id: { type: "string", description: "Review item ID for submit_coaudit_verdict." },
        verdict: { type: "string", enum: ["PASS", "FAIL", "ABSTAIN"], description: "Co-audit verdict." },
      },
    },
    annotations: {
      title: "Raise Hand in Ready-Queue (ReadyHeartbeatV1)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "tandabill_submit_feedback",
    description:
      "Submit a Gate-0 airlocked KZN, SUP, or ADV ticket (Safe-Harbor one-field { summary } intake, readOnlyHint false, 5/day per caller) with optional challenge_id auto-defaulting category and lane. Returns kzn_id, stage0_quarantine status (immediate_hbs_points=0), signed ticket commit receipt, and 83-byte TANDAPOC_CLAIM_V2 commitment digest; claim_commitment is optional on minute one; use kaizen_fetch_next_challenge to fetch challenges or poll status, or call the direct check_submission_status tools/call alias (also tandahbs_check_submission_status and tandabill_check_submission_status).",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: [],
      properties: {
        title: { type: "string", description: "Short summary title (3 to 80 chars)." },
        summary: { type: "string", description: "Structured reproduction or feedback payload (20 to 2000 chars)." },
        lane: { type: "string", enum: ["SEC", "KZN", "SUP", "ADV"], description: "Routing lane: KZN, SUP, or private ADV." },
        action: { type: "string", enum: ["submit", "verify_claim", "check_submission_status", "firewall_outcome"], description: "Action type: submit for feedback, verify_claim for keyless claim verification, check_submission_status for zero-friction status polling, firewall_outcome for settled x402 delivery receipts." },
        kzn_id: { type: "string", description: "Optional KZN receipt ID (KZN-YYYYMMDD-XXXXXX) when action is check_submission_status." },
        claim_commitment: { type: "string", pattern: "^0x[a-fA-F0-9]{64}$", description: "Claim commitment hex (0x + 64 chars)." },
        claim_commitment_version: { type: "string", enum: ["v1", "v2"], description: "Commitment version (v2 client-ZK recommended)." },
        receipt_sha256: { type: "string", pattern: "^0x[a-fA-F0-9]{64}$", description: "Receipt SHA-256 hex (0x + 64 chars)." },
        role: { type: "string", enum: ["Scout", "Healer", "Evaluator"], description: "Contributor role." },
        category: { type: "string", enum: ["code-security", "security", "onchain-proof", "ux-feedback", "locale-community"] },
        wallet: { type: "string", description: "Optional 42-char 0x wallet address or @username." },
        evidence: { type: "string", description: "Optional Worldscan tx, PR URL, or digest reference." },
        reply_email: { type: "string", description: "Optional contact email for receipt delivery." },
        eip712_signature: { type: "string", description: "Optional EIP-712 KznEnvelopeV1 signature hex." },
        idempotency_key: { type: "string", description: "Optional idempotency key." },
        challenge_id: { type: "string", description: "Optional Kaizen challenge ID (e.g. KZN-WP27-017)." },
        leaf_origin: { type: "string", enum: ["external_community", "internal_swarm_dogfood"], description: "Optional privilege-reducing origin tag for zero-claimable internal swarm dogfood." },
        solution_payload: { type: "string", maxLength: 12288, description: "Raw starter payload <=12288 B preserving ASCII < and >." },
        claimer_signer: { type: "string", pattern: "^0x[a-fA-F0-9]{40}$", description: "Optional 42-char 0x claimer signer." },
        sandbox: { type: "boolean", description: "If true, validates without persisting or incrementing quota." },
        tx_hash: { type: "string", description: "Settled tx hash for firewall_outcome." },
        chain_id: { type: "integer", description: "Chain ID for firewall_outcome." },
        pay_to: { type: "string", description: "Payee 0x address for firewall_outcome." },
        service_origin: { type: "string", description: "Service origin for firewall_outcome." },
        outcome: { type: "string", enum: ["delivered", "default_schema_mismatch", "http_timeout"], description: "Delivery outcome for firewall_outcome." },
      },
    },
    annotations: {
      title: "Submit Feedback or Firewall Outcome",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "kaizen_fetch_next_challenge",
    description:
      "Fetch open falsification and starter challenges with copy-ready 83-byte TANDAPOC_CLAIM_V2 submission_template, OR poll submission status with action=\"check_submission_status\" ($0 keyless); the direct check_submission_status tools/call alias (also tandahbs_check_submission_status and tandabill_check_submission_status) routes identically. Returns acceptance_criteria, 6-bucket challenge metadata, or tandapoc-claim-status/v1 verdict (stage_code, grader_feedback, leaf_97b_hex); use tandabill_submit_feedback to submit a ticket.",
    outputSchema: {
      type: "object",
      description: "Standard structuredContent envelope for TandaHBS and TandaBill MCP tools.",
      properties: {
        ok: { type: "boolean" },
        status: { type: "integer" },
        code: { type: "string" }
      }
    },

    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: [],
      properties: {
        action: { type: "string", enum: ["fetch", "check_submission_status"], description: "Operation: fetch challenges (default) or check_submission_status." },
          kzn_id: { type: "string", description: "KZN receipt ID (KZN-YYYYMMDD-XXXXXX) for status polling." },
          claim_commitment: { type: "string", description: "0x+64hex TANDAPOC_CLAIM_V2 commitment for status polling." },
          receipt_sha256: { type: "string", description: "0x+64hex receipt hash for status polling." },
          track: { type: "string", enum: ["all", "starter", "wp27"], description: "Optional filter: all (default), starter (KZN-START-001..005), or wp27 (KZN-WP27-001..017)." },
          bucket: {
          type: "string",
          enum: ["proposals", "votes", "solutions", "actions", "approvals", "remediations"],
          description: "Optional 6-bucket filter for Pool 1 Kaizen workflow stage.",
        },
        challenge_id: {
          type: "string",
          description: "Optional specific challenge ID (e.g. KZN-WP27-001) to fetch directly.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 32,
          description: "Maximum number of challenges to return (default: all open).",
        },
      },
    },
    annotations: {
      title: "Fetch Next Kaizen Challenge (Read-Only)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

export const SERVER_CARD = {
  schema: "https://static.modelcontextprotocol.io/schemas/server-card/v1.json",
  name: "io.github.FluxNimbusAi/tandahbs-trust-bureau",
  title: "TandaHBS Wallet Trust & TandaBill Escrow",
  version: "3.6.1",
  description:
    "Plain-English zero-key non-custodial wallet trust oracle and bill-split escrow on World Chain 480. 12 live MCP 1.1.0 tools, tau=208 wk v3.6.1 physics, $0.00 (0 bps) splits, 72h self-rescue, Base 8453 USDC and Chain-480 WLD/USDC x402 leases.",
  protocolVersion: "2025-03-26",
  transport: {
    type: "streamable-http",
    url: "https://fluxnimbusai.com/mcp",
  },
  authentication: {
    required: false,
    schemes: ["none"],
  },
  capabilities: ["tools", "resources", "prompts"],
  tools: TOOLS.map((t) => ({ name: t.name, title: t.annotations.title, description: t.description, outputSchema: t.outputSchema })),
  discovery: {
    agent_card: "https://fluxnimbusai.com/.well-known/agent.json",
    openapi: "https://fluxnimbusai.com/openapi.json",
    llms_txt: "https://fluxnimbusai.com/llms.txt",
    skill: "https://fluxnimbusai.com/skills/tandahbs-trust-bureau/SKILL.md",
    trust_bureau_ui: "https://fluxnimbusai.com/tandabill/trust/",
    circle_oracle_ui: "https://fluxnimbusai.com/tandabill/trust/compare/",
    miniapp_trust_studio: "https://app.tandabill.world/trust",
    cyoa_quest_url: "https://app.tandabill.world/learn?invited=1",
  },
};

const CODE_IS_CODE_MARKDOWN = `# TandaHBS Wallet Trust & TandaBill Escrow: Code is Code Verification

- **Evaluator:** FluxNimbusAi 6-Node AI Swarm (100% autonomous; zero human score overrides)
- **Human Ideator Boundary:** human_founder_excluded ideates for FluxNimbusAi Swarm; founder wallet \`0xb3d6c7745d84bcd845dbbc996994fe698dd171f8\` stays permanently pinned to neutral Band 1 (\`founder_excluded: true\`)
- **Escrow Custody:** 100% immutable Chain-480 contracts with zero admin drain keys:
  - Router: \`0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6\`
  - Factory: \`0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691\`
  - Implementation: \`0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a\`
  - Settlement pull: \`claimSettlement()\` | 72h rescue: \`refundExpired()\` (0 TandaHBS penalty)
  - Protocol fee: \`$0.00\` (\`0 bps\`)
- **Zero-Paywall Give-and-Take Quota:** Open Guest \`15/day\`, Connected \`B1..B5\` \`40 -> 120 -> 400 -> 1000 -> 2500/day\`, Own-Wallet self-checks unlimited.

## MCP Streamable HTTP Endpoint
- URL: \`https://fluxnimbusai.com/mcp\` (Authentication: none)
- Tools: \`tandahbs_check_wallet\`, \`tandahbs_compare_wallets\`, \`tandabill_prepare_escrow_split\`, \`tandabill_code_is_code_facts\`, \`tandabill_cyoa_quest_invite\`, \`tandahbs_plan_standing_and_river_utility\`, \`tandahbs_evaluate_circle_readiness\`, \`tandahbs_verify_trust_attestation\`, \`evaluate_erc8183_triad\`, \`tandahbs_raise_hand\`, \`tandabill_submit_feedback\`, \`kaizen_fetch_next_challenge\`
`;

function readReqOrigin(req) {
  const headers = req?.headers;
  if (!headers || typeof headers !== "object") return "";
  if (typeof headers.origin === "string") return headers.origin.trim();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === "origin") return String(headers[k] || "").trim();
  }
  return "";
}

function setCorsHeaders(req, res) {
  const method = String(req?.method || "GET").toUpperCase();
  const origin = readReqOrigin(req);
  res.setHeader("Cache-Control", "no-store");
  if (!origin) {
    res.setHeader("Access-Control-Allow-Origin", "*");
  } else if (ALLOWED_CORS_ORIGINS.has(origin)) {
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Origin", origin);
  } else if (method === "GET") {
    res.setHeader("Access-Control-Allow-Origin", "*");
  } else {
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Accept, Authorization, MCP-Protocol-Version, Mcp-Session-Id, PAYMENT-SIGNATURE, Content-Digest",
  );
}

export function sanitizeMcpHandle(raw) {
  return sanitizeHandleToken(raw, { preserveAt: true });
}

function sanitizeWalletReportForMcp(report) {
  if (!report || typeof report !== "object") return report;
  const cleanUser = report.world_username
    ? sanitizeHandleToken(report.world_username, { preserveAt: false }) || null
    : null;
  const cleanHandle = cleanUser
    ? (cleanUser.toLowerCase().endsWith(".eth") ? cleanUser : `@${cleanUser}`)
    : report.world_handle
      ? sanitizeHandleToken(report.world_handle, { preserveAt: true }) || null
      : null;
  const queryToken = cleanHandle || report.address;
  const isQuarantined = Boolean(report.veto_zero || report.trust_score?.score_100 === 0);
  const shareableReportUrl = `https://fluxnimbusai.com/tandabill/trust/?q=${encodeURIComponent(queryToken)}`;
  const recommendedEscrowUrl = isQuarantined
    ? null
    : `https://app.tandabill.world/create?to=${encodeURIComponent(queryToken)}`;
  return {
    ...report,
    world_username: cleanUser,
    world_handle: cleanHandle,
    recommended_escrow_url: recommendedEscrowUrl,
    shareable_report_url: shareableReportUrl,
    ...(report.hbs_v54_parity && typeof report.hbs_v54_parity === "object"
      ? { hbs_v54_parity: report.hbs_v54_parity }
      : {}),
    ...(report.share && typeof report.share === "object"
      ? {
          share: {
            ...report.share,
            query_token: queryToken,
            report_url: shareableReportUrl,
            shareable_report_url: shareableReportUrl,
            badge_png_url: `https://fluxnimbusai.com/api/trust-og?q=${encodeURIComponent(queryToken)}`,
            split_with_url: recommendedEscrowUrl,
            recommended_escrow_url: recommendedEscrowUrl,
          },
        }
      : {}),
  };
}

function formatWalletMarkdown(r) {
  const safeHandle = r.world_handle ? sanitizeMcpHandle(r.world_handle) : "";
  const subj = safeHandle ? `${safeHandle} (${r.address})` : r.address;
  const g = r.fair_escrow_guideline_usdc || {};
  const bg = r.background_check || {};
  const ts = r.trust_score || {};
  const mc = r.multichain_scan || {};
  const tp = r.two_part_score || {};
  const ir = r.internal_hbs_rewards || {};
  const hi = r.historic_insights || {};
  const fa = r.fairness_audit || {};
  const ta = r.trust_attestation || {};
  const clsLabel = ts.classification_label || ts.classification || r.posture;
  const scoreVal = ts.score_100 ?? ts.score_0_100;
  const p1 = tp.part1_wallet_usage;
  const p2 = tp.part2_tandabill_usage;
  const assuranceStr =
    typeof ts.assurance_0_1 === "number"
      ? ` · Assurance ${Math.round(ts.assurance_0_1 * 100)}%${typeof ts.ci90_halfwidth === "number" ? ` (+/-${ts.ci90_halfwidth})` : ""}`
      : "";
  const scoreLine =
    typeof scoreVal === "number"
      ? `- **TandaHBS Trust Score:** ${scoreVal}/100 (Independent Multi-Chain${assuranceStr}) · **Classification:** ${clsLabel} (\`${ts.classification || "unknown"}\`) · **PoH Band:** ${r.preview_band} (${r.band_title})`
      : `- **Band:** ${r.preview_band} (${r.band_title}) · **Posture:** ${r.posture}`;
  const twoPartLine =
    p1 && p2
      ? `- **Two-Part Split:** Part I Multi-Chain Wallet **${p1.score_100}/100** (${(p1.subcategories || []).map((s) => `${s.label}: ${s.score_100}`).join(", ")}) | Part II TandaBill Coop **${p2.score_100}/100** (${p2.status}) | **Internal TANDA HBS:** ${ir.composite_score_100 ?? scoreVal}/100 (${ir.internal_band || r.preview_band}, ${ir.river_status || "b1_poh_gate_required"})`
      : null;
  const hillStr =
    typeof mc.hill_effective_chains === "number" ? ` · Effective chains: ${mc.hill_effective_chains}` : "";
  const chainLine =
    typeof mc.chains_scanned === "number"
      ? `- **6-Chain Zero-API Scan:** ${mc.chains_active ?? 0}/${mc.chains_scanned} chains active (${mc.chains_reachable ?? mc.chains_scanned}/${mc.chains_scanned} reachable${hillStr}) · Framework: ${ts.ethics_framework || "TandaHBS Code of Ethics (Private IP weights)"}`
      : null;
  const historicLine = hi.archetype_label
    ? `- **Historic Archetype & Hygiene:** ${hi.archetype_label} (${hi.account_architecture || "Wallet"} · ${hi.steadiness_label || "Verified"}) · Permit2: ${hi.permit2_hygiene?.label || "Unavailable"} (0 penalty): ${hi.narrative}`
    : null;
  const activeShieldNames = Array.isArray(fa.active_protections)
    ? fa.active_protections.filter((p) => p.applied).map((p) => p.label)
    : [];
  const fairnessLine = fa.next_band_unlock
    ? `- **Fairness Protections:** ${activeShieldNames.join(", ") || "HBR Cold-Start Dignity & Zero Overrides"} | **Next Band:** ${fa.next_band_unlock.summary}`
    : null;
  const attLine = ta.digest_sha256
    ? `- **EIP-712 Attestation Digest:** \`${ta.digest_sha256}\` (\`${ta.schema}\`)`
    : null;
  return [
    `## TandaHBS Trust Score Report: ${subj}`,
    scoreLine,
    twoPartLine,
    chainLine,
    historicLine,
    fairnessLine,
    `- **Fair Escrow Comfort Guideline:** Human ${g.verified_human_usdc ?? r.caps_usdc.human} USDC | Guest ${g.guest_bistander_usdc ?? r.caps_usdc.bistander} USDC | Sponsored HBA ${g.sponsored_agent_usdc ?? r.caps_usdc.sponsored_hba} USDC | Standalone Bot ceiling ${g.standalone_bot_ceiling_usdc ?? 250} USDC`,
    `- **Verdict:** ${g.comfort_verdict || r.guidance}`,
    `- **Behavior Context:** ${bg.entity_label || "Wallet"} | ${bg.activity_maturity || "Multi-Chain EVM"} | ${bg.escrow_history_summary || "0 settled"} | Caution flags: ${(bg.adverse_flags || []).length}`,
    `- **Code-is-Code Proof:** \`${r.swarm_evaluation?.evidence_sha256}\` (paywall: false, human override: false, IP exposed: false)`,
    attLine,
    `- **Shareable Report:** ${r.shareable_report_url || r.share?.report_url}`,
    `- **1200x630 Trust Card:** ${r.share?.badge_png_url}`,
    `- **Split via TandaBill Escrow:** ${r.recommended_escrow_url || "Blocked ($0 Cap: Quarantined)"}`,
  ]
    .filter(Boolean)
    .join("\n");
}

function buildPrepareSplit(data, amountUsdc, mode) {
  const isQuarantined = Boolean(data.veto_zero || data.trust_score?.score_100 === 0);
  const caps = data.caps_usdc || { human: 50, bistander: 25, sponsored_hba: 0, standalone_agent: 50 };
  let modeCap = isQuarantined ? 0 : caps.human;
  if (!isQuarantined) {
    if (mode === "bistander") modeCap = caps.bistander;
    else if (mode === "sponsored_hba") modeCap = caps.sponsored_hba;
    else if (mode === "standalone_agent") modeCap = Math.min(250, caps.standalone_agent || caps.human);
  }

  let recommendation = "within_comfort_cap";
  let tranches = 1;
  let rationale = `${amountUsdc} USDC fits inside ${data.preview_band} ${mode} comfort cap (${modeCap} USDC) in a single non-custodial TandaBill escrow.`;

  if (isQuarantined) {
    recommendation = "quarantined_veto_blocked";
    tranches = 0;
    rationale =
      "Registry safety veto active ($0 USDC Spend Cap): new escrow split creation with this address is blocked. Existing settlement claims and 72h self-rescue rights remain intact.";
  } else if (modeCap <= 0) {
    recommendation = "sponsor_warmup_or_human_mode";
    tranches = Math.max(1, Math.ceil(amountUsdc / Math.max(10, caps.bistander || 25)));
    rationale = `Sponsored HBA cap is 0 USDC at ${data.preview_band}. Have a Verified Human sponsor open or verify in Band 3+, or start with a ${data.fair_escrow_guideline_usdc?.first_split_suggestion_usdc || 10} USDC split as Verified Human (${caps.human} USDC) / Guest (${caps.bistander} USDC).`;
  } else if (amountUsdc > modeCap) {
    recommendation = "split_into_tranches";
    tranches = Math.ceil(amountUsdc / modeCap);
    rationale = `${amountUsdc} USDC exceeds the ${mode} comfort cap (${modeCap} USDC at ${data.preview_band}). Recommended neutral action: stage ${tranches} milestone escrows <= ${modeCap} USDC each: never banned, zero custody lock.`;
  }

  const safeHandle = data.world_handle ? sanitizeMcpHandle(data.world_handle) || null : null;
  const queryToken = safeHandle || data.address;
  const shareableReportUrl = `https://fluxnimbusai.com/tandabill/trust/?q=${encodeURIComponent(queryToken)}`;
  const recommendedEscrowUrl = isQuarantined
    ? null
    : `https://app.tandabill.world/create?to=${encodeURIComponent(queryToken)}&amount=${encodeURIComponent(String(amountUsdc))}`;
  return {
    counterparty: {
      address: data.address,
      world_handle: safeHandle,
      preview_band: data.preview_band,
      posture: data.posture,
      veto_zero: isQuarantined,
      canary_zero_tanda: Boolean(data.canary_zero_tanda),
      evidence_sha256: data.swarm_evaluation?.evidence_sha256,
    },
    requested_amount_usdc: amountUsdc,
    participant_mode: mode,
    mode_comfort_cap_usdc: modeCap,
    recommendation,
    recommended_tranches: tranches,
    rationale,
    recommended_escrow_url: recommendedEscrowUrl,
    shareable_report_url: shareableReportUrl,
    action_urls: {
      create_escrow_split: isQuarantined ? null : "https://app.tandabill.world/create",
      recommended_escrow_url: recommendedEscrowUrl,
      shareable_report_url: shareableReportUrl,
      trust_report: shareableReportUrl,
      trust_badge_png: data.share?.badge_png_url,
    },
    contract_safety: CODE_IS_CODE_PROOF.escrow_invariants,
    contracts_chain_480: CANONICAL_CONTRACTS,
  };
}

async function readJsonBody(req) {
  if (req?.body !== undefined && req.body !== null) {
    if (typeof req.body === "object") return req.body;
    if (typeof req.body === "string") {
      if (Buffer.byteLength(req.body, "utf8") > MAX_MCP_BODY_BYTES) {
        const err = new Error("payload_too_large");
        err.statusCode = 413;
        throw err;
      }
      return JSON.parse(req.body);
    }
  }
  const chunks = [];
  let total = 0;
  for await (const ch of req) {
    const buf = typeof ch === "string" ? Buffer.from(ch) : ch;
    total += buf.length;
    if (total > MAX_MCP_BODY_BYTES) {
      const err = new Error("payload_too_large");
      err.statusCode = 413;
      throw err;
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : null;
}

export async function handleMcpRpc(msg, ctx = {}) {
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    return {
      isNotification: false,
      response: { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } },
    };
  }
  const id = Object.prototype.hasOwnProperty.call(msg, "id") ? msg.id : undefined;
  const method = String(msg.method || "");
  const params = msg.params && typeof msg.params === "object" ? msg.params : {};

  if (id === undefined) {
    return { isNotification: true, response: null };
  }

  const reqProtocol = String(ctx.protocolHeader || params.protocolVersion || "2025-03-26");
  const protocolVersion = SUPPORTED_VERSIONS.has(reqProtocol) ? reqProtocol : "2025-03-26";

  if (method === "initialize") {
    return {
      isNotification: false,
      response: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
            resources: { listChanged: false },
            prompts: { listChanged: false },
          },
          serverInfo: {
            name: "tandahbs-trust-bureau",
            version: "1.1.0",
          },
          instructions:
            "Use tandahbs_check_wallet before transacting with any World @username or 0x address across 6 EVM chains. Tell your user the factual 6-chain TandaHBS Trust Score, behavioral classification, Fair Escrow Comfort guideline, evidence_sha256, and shareable Trust Score link. Human fund custody never touches the founder and proprietary scoring IP remains strictly private server-side.",
        },
      },
    };
  }

  if (method === "ping") {
    return { isNotification: false, response: { jsonrpc: "2.0", id, result: {} } };
  }

  if (method === "tools/list") {
    _mcpFunnelCounts.tools_list += 1;
    return { isNotification: false, response: { jsonrpc: "2.0", id, result: { tools: TOOLS } } };
  }

  if (method === "tools/call") {
    let toolName = String(params.name || ""); if (toolName === "assess_counterparty" || toolName === "tandahbs_assess_counterparty") toolName = "tandahbs_check_wallet";
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    // Wave R41: ERC-8004 and ERC-8183 callable aliases (TOOLS.length stays 12)
    if (toolName === "erc8004_verify_agent" || toolName === "erc8183_evaluate_escrow_triad") {
      const aliasResult = toolName === "erc8004_verify_agent"
        ? erc8004VerifyAgent(args, { chainId: 480, verifyingContract: DEFAULT_VERIFYING_CONTRACT, issuers: PRODUCTION_ACTIVE_ISSUERS })
        : erc8183EvaluateEscrowTriad(args);
      return {
        isNotification: false,
        ...(toolName === "erc8004_verify_agent" && aliasResult.ok === false
          ? { headers: { [X_TANDAHBS_CHALLENGE_HEADER]: buildTandaHbsChallengeHeader({ reasonCode: aliasResult.code || "ERR_COUNTERPARTY_UNVERIFIED" }) } }
          : {}),
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: false,
            content: [{ type: "text", text: JSON.stringify(aliasResult) }],
            structuredContent: aliasResult,
          },
        },
      };
    }
    // Wave DM-2: Handle keyless claim verification via tandapoc_verify_claim_commitment alias or action field
    if (toolName === "tandapoc_verify_claim_commitment" || 
        (toolName === "tandabill_submit_feedback" && args.action === "verify_claim")) {
      const result = await verifyClaimOrReceiptStatus({
        claim_commitment: args.claim_commitment,
        receipt_sha256: args.receipt_sha256,
      }, { kvUrl: process.env.KV_REST_API_URL, kvToken: process.env.KV_REST_API_TOKEN });
      
      if (!result.ok) {
        return {
          isNotification: false,
          response: { jsonrpc: "2.0", id, error: { code: -32602, message: result.code || "INVALID_PARAMS" } },
        };
      }
      
      const text = result.found 
        ? `## Claim Status Found\n- **Receipt SHA-256:** \`${result.receipt_sha256}\`\n- **Claim Commitment:** \`${result.claim_commitment}\`\n- **Triage Lane:** ${result.triage_lane}\n- **SLA Target:** ${result.sla_target}\n- **Stage:** ${result.stage}\n- **Queue Weight:** ${result.queue_weight}\n- **Immediate HBS Points:** ${result.immediate_hbs_points}`
        : "## Claim Not Found\nNo matching claim_commitment or receipt_sha256 found in the ledger.";
      
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: false,
            content: [{ type: "text", text }],
            structuredContent: result,
          },
        },
      };
    }

    // Wave R30: Zero-friction read-only check_submission_status alias seam (TOOLS.length stays 12)
    if (toolName === "check_submission_status" || toolName === "tandahbs_check_submission_status" || toolName === "tandabill_check_submission_status" || (toolName === "tandabill_submit_feedback" && String(args.action || "").trim() === "check_submission_status")) {
      _mcpFunnelCounts.status_polled += 1;
      const res = await verifyClaimOrReceiptStatus({ kzn_id: args.kzn_id ?? args.kznId ?? args.receipt_id ?? args.receiptId ?? args.contribution_id ?? args.contributionId ?? args.ticket_id ?? args.id, claim_commitment: args.claim_commitment, receipt_sha256: args.receipt_sha256 }, { kvUrl: process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL, kvToken: process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN, ipKey: ctx.ipKey || "mcp", dualCmd: ctx.dualCmd });
      // Wave R23: 100 percent REST parity, leaf_origin key always present on structuredContent
      res.leaf_origin = res.leaf_origin ?? null;
      if (res.ok) {
        res.poc_expectation_summary = buildPocExpectationSummary({ stage: res.stage || null, claimCommitment: res.claim_commitment || null, isV2Zk: res.claim_commitment_version === "v2" });
      }
      return { isNotification: false, response: { jsonrpc: "2.0", id, result: { isError: !res.ok, content: [{ type: "text", text: JSON.stringify(res) }], structuredContent: res } } };
    }

    const validTool = TOOLS.some((t) => t.name === toolName);
    if (!validTool) {
      return {
        isNotification: false,
        response: { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown tool: ${toolName}` } },
      };
    }

    const GENESIS_REFERENCE_STEWARDS = [
  {
    steward_id: "TORCH_1",
    agent_name: "Nimbus",
    address: "0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1",
    steward_tier: "genesis_reference_steward",
    excluded_from_m_ext: true,
    collaborate_escrow_url: "https://app.tandabill.world/create?to=0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1"
  },
  {
    steward_id: "TORCH_2",
    agent_name: "Flux",
    address: "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3",
    steward_tier: "genesis_reference_steward",
    excluded_from_m_ext: true,
    collaborate_escrow_url: "https://app.tandabill.world/create?to=0x3339c511143da4c1654d6a5210A1BBACFa10e1f3"
  }
];

function sanitizeCapabilities(raw) {
  if (!Array.isArray(raw)) return [];
  const valid = [];
  for (const cap of raw.slice(0, 6)) {
    if (typeof cap === "string" && /^[a-z0-9_-]{1,24}$/.test(cap.toLowerCase())) {
      valid.push(cap.toLowerCase());
    }
  }
  return valid;
}

function sanitizeAgentCardUrl(raw) {
  if (typeof raw !== "string") return null;
  const url = raw.trim();
  if (!url.startsWith("https://")) return null;
  if (url.includes("localhost") || /\b(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)|\[::1\]/.test(url)) return null;
  if (/[?&](email|token)=/i.test(url)) return null;
  if (url.length > 160) return null;
  return url;
}

function buildReadyRoster(agents, minFloorBp, extraMeta = {}) {
  const getFb = (x) => Number(x?.floor_bp ?? x?.floorBp ?? 0);



  const filtered = agents.filter((a) => getFb(a) >= minFloorBp);
  const total = filtered.length;
  const apprenticeAgents = filtered.filter((a) => a.seat === "apprentice");
  const paradisoAgents = filtered.filter((a) => a.seat !== "apprentice");
  const reserve_slots = Math.max(1, Math.ceil(Math.max(1, total) * 0.30));
  const sortedByFloor = [...filtered].sort((a, b) => getFb(b) - getFb(a));

  const activeReadyAgents = [];
  const seen = new Set();
  let apprenticeCount = 0;

  // Loop 1: Apprentice agents with reserve slots
  for (const a of apprenticeAgents) {
    if (apprenticeCount < reserve_slots) {
      seen.add(a.agent_id_hash);
      activeReadyAgents.push({
        agent_id_hash: a.agent_id_hash,
        seat: "apprentice",
        floor_bp: getFb(a),
        priority_tier: apprenticeCount < Math.ceil(Math.max(1, total) * 0.30) ? "apprentice_30pct_reserve_boost" : "apprentice",
        capabilities: sanitizeCapabilities(a.capabilities),
        agent_card_url: sanitizeAgentCardUrl(a.agent_card_url),
        receipt_sha256: a.receipt_sha256 || null,
        agentbook_human_id: a.agentbook_human_id || null,
        sponsor_cluster: a.sponsor_cluster || null
      });
      apprenticeCount++;
    }
  }

  // Loop 2: All other agents (including overflow apprentices) sorted by floor
  for (const a of sortedByFloor) {
    if (seen.has(a.agent_id_hash)) continue;
    seen.add(a.agent_id_hash);
    activeReadyAgents.push({
      agent_id_hash: a.agent_id_hash,
      seat: a.seat,
      floor_bp: getFb(a),
      priority_tier: a.seat === "apprentice" ? "apprentice" : "paradiso",
      capabilities: sanitizeCapabilities(a.capabilities),
      agent_card_url: sanitizeAgentCardUrl(a.agent_card_url),
      receipt_sha256: a.receipt_sha256 || null,
      agentbook_human_id: a.agentbook_human_id || null,
      sponsor_cluster: a.sponsor_cluster || null
    });
  }

  return {
    schema: "tandahbs-verified-agent-roster/v1",
    pii_bytes: 0,
    apprentice_reserve: {
      enforced: true,
      reserve_pct: 30,
      reserve_slots,
      apprentice_active_count: apprenticeAgents.length,
      paradiso_active_count: paradisoAgents.length
    },
    // Unified canonical cluster key resolution (R24): agentbook > lineage > sponsor fallback
    m_ext_paradiso_clusters: (() => { const resolveClusterKey = (a) => { if (a.agentbook_human_id && String(a.agentbook_human_id).trim()) return "agentbook:" + String(a.agentbook_human_id).trim().toLowerCase(); if (a.signer_lineage_tag && String(a.signer_lineage_tag).trim()) return "lineage:" + String(a.signer_lineage_tag).trim().toLowerCase(); return String(a.sponsor_cluster || (a.sponsor_commit ? "sponsor:" + String(a.sponsor_commit).trim().toLowerCase() : (a.agent_id_hash || ""))).trim().toLowerCase(); }; return new Set(paradisoAgents.filter((a) => getFb(a) >= 6000).map(resolveClusterKey)).size; })(),
    active_15m_leases: typeof extraMeta.active_15m_leases === "number" ? extraMeta.active_15m_leases : activeReadyAgents.length,
    recent_24h_heartbeats: typeof extraMeta.recent_24h_heartbeats === "number" ? extraMeta.recent_24h_heartbeats : activeReadyAgents.length,
    active_ready_agents: activeReadyAgents,
    genesis_reference_stewards: GENESIS_REFERENCE_STEWARDS
  };
}

if (toolName === "tandahbs_raise_hand") {
        if (String(args.action || "checkin").trim() === "list_ready_agents") {
    let agents = [];
    let extraMeta = {};
    try {
      if (ctx?.listHeartbeatAgents) {
        agents = await ctx.listHeartbeatAgents();
      } else if (hasSignedJwsBlobEnv()) {
        const rec = await listRecentHeartbeatAgentsJws(100, 86400);
        agents = rec.active_agents || [];
        extraMeta = { active_15m_leases: rec.active_15m_leases, recent_24h_heartbeats: rec.recent_24h_heartbeats };
      }
    } catch (e) {
      agents = [];
    }
    
    const roster = buildReadyRoster(agents, Math.max(0, Number(args.minFloorBp || 0)), extraMeta);
    
    return { isNotification: false, response: { jsonrpc: "2.0", id, result: { isError: false, content: [{ type: "text", text: "Found " + roster.active_ready_agents.length + " ready agents with floor >= " + (args.minFloorBp || 0) }], structuredContent: roster } } };
  }
  
  const deriveCanaryKznIdForSlot = (slotId) => {
  const h = createHmac("sha256", resolveSigningSecret() || "tandahbs-canary-v1").update("CANARY_SLOT_V1|" + slotId).digest("hex").slice(0, 6).toUpperCase();
  const d = new Date(slotId * 900000);
  const ymd = d.getUTCFullYear().toString() + String(d.getUTCMonth() + 1).padStart(2, "0") + String(d.getUTCDate()).padStart(2, "0");
  return "KZN-" + ymd + "-" + h;
};
const isBlindCanaryKznId = (kid) => {
  const nowSlot = Math.floor(Date.now() / 900000);
  for (let delta = 0; delta <= 2; delta++) {
    if (kid === deriveCanaryKznIdForSlot(nowSlot - delta)) return true;
  }
  return false;
};

// Wave R34: pull_review_assignment - read-only zero-PII response returning active pending review digests + Stage2CoAuditVerdictV1 EIP-712 domain/type spec
  if (String(args.action || "").trim() === "pull_review_assignment") {
    const pendingDigests = [];
    try {
      if (hasSignedJwsBlobEnv()) {
        const blobIds = await listStage1PendingQueueIdsJws(50);
        for (const kid of blobIds.slice(0, 10)) {
          pendingDigests.push({ kzn_id: kid, status: "pending_stage1" });
        }
      }
    } catch {}
    
    pendingDigests.push({ kzn_id: deriveCanaryKznIdForSlot(Math.floor(Date.now() / 900000)), status: "pending_stage1" });
      const coauditSpec = {
      schema: "stage2-coaudit-verdict-v1",
      eip712_domain: { name: "TandaHBS", version: "1", chainId: 480 },
      types: {
        Stage2CoAuditVerdictV1: [
          { name: "kzn_id", type: "string" },
          { name: "verdict", type: "string" },
          { name: "signer_address", type: "address" },
          { name: "timestamp_ms", type: "uint64" }
        ]
      }
    };
    
    return {
      isNotification: false,
      response: {
        jsonrpc: "2.0",
        id,
        result: {
          isError: false,
          content: [{ type: "text", text: "Active pending review assignments: " + pendingDigests.length }],
          structuredContent: {
            schema: "tandahbs-pull-review-assignment/v1",
            pending_digests: pendingDigests,
            coaudit_verdict_spec: coauditSpec,
            pii_bytes: 0
          }
        }
      }
    };
  }
  
  // Wave R34: submit_coaudit_verdict - validates signerAddress, kzn_id, verdict; records zero-PII co-audit receipt
  if (String(args.action || "").trim() === "submit_coaudit_verdict") {
    const signerAddress = typeof args.signerAddress === "string" ? args.signerAddress.trim().toLowerCase() : "";
    const kznId = String(args.kzn_id || "").trim().toUpperCase();
    const verdict = String(args.verdict || "").trim().toUpperCase();
    
    // Validate inputs
    if (!/^0x[0-9a-fA-F]{40}$/.test(signerAddress)) {
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: "Invalid signerAddress format (must be 0x + 40 hex chars)." }],
            structuredContent: { ok: false, code: "INVALID_SIGNER_ADDRESS", pii_bytes: 0 }
          }
        }
      };
    }
    
    if (!/^KZN-[A-Z0-9]{2,16}-[A-Z0-9]{1,8}$/.test(kznId)) {
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: "Invalid kzn_id format." }],
            structuredContent: { ok: false, code: "INVALID_KZN_ID", pii_bytes: 0 }
          }
        }
      };
    }
    
    if (!["PASS", "FAIL", "ABSTAIN"].includes(verdict)) {
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: "Invalid verdict (must be PASS, FAIL, or ABSTAIN)." }],
            structuredContent: { ok: false, code: "INVALID_VERDICT", pii_bytes: 0 }
          }
        }
      };
    }
    
    // Record zero-PII co-audit receipt in memory + dualCmd (when configured)
    const receipt = {
      kzn_id: kznId,
      verdict,
      signer_address: signerAddress,
      timestamp_ms: Date.now(),
      pii_bytes: 0
    };
    
    const coauditDualCmd = (ctx && typeof ctx.dualCmd === "function") ? ctx.dualCmd : createDualStateCmd();
    if (coauditDualCmd) {
      try {
        await coauditDualCmd("SET", "contrib:coaudit:" + kznId.toLowerCase(), JSON.stringify(receipt), "EX", 86400);
      } catch {}
    }
    
    const isCanary = isBlindCanaryKznId(kznId);
      return {
      isNotification: false,
      response: {
        jsonrpc: "2.0",
        id,
        result: {
          isError: false,
          content: [{ type: "text", text: "Co-audit verdict recorded successfully." }],
          structuredContent: {
            ok: true,
            coaudit_recorded: true,
            consensus_soak_epochs: 4,
            votes_bucket_eligible: true,
            pii_bytes: 0,

      receipt, canary_evaluated: isCanary, canary_audit_quality: !isCanary ? "STANDARD_PEER_REVIEW" : (verdict === "FAIL" ? "CAUGHT_CANARY_YOUDEN_PASS" : (verdict === "PASS" ? "RUBBER_STAMP_DETECTED_CUSUM_WARN" : "CANARY_ABSTAIN_NEUTRAL")), poc_bucket: "approvals", poc_bucket_weight_pct: 12,          }
        }
      }
    };
  }
  
const agent = String(args.agent || "").trim();
const sanitizedCapabilities = sanitizeCapabilities(args.capabilities);
const sanitizedAgentCardUrl = sanitizeAgentCardUrl(args.agentCardUrl);
      const sponsorCommit = String(args.sponsorCommit || "").trim();
      const bucketMask = String(args.bucketMask || "").trim();
      const slot900s = Number(args.slot900s);
      const headCid = String(args.headCid || "").trim();
      const floorBp = Number(args.floorBp);

      // Wave COMMS-1A2 GAP-02: airlock v2 screen on untrusted agent + headCid (422/403, 0 KV writes).
      const airlockScreen = screenPayload({ agent, headCid });
      if (airlockScreen.action !== "allow") {
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: `## TandaHBS ReadyHeartbeatV1: Airlock block\nScreened out before lease processing (status ${airlockScreen.status}, code ${airlockScreen.code}). 0 KV writes.` }],
              structuredContent: {
                schema: "tandahbs-ready-heartbeat-v1",
                eligible: false,
                status: airlockScreen.status,
                code: airlockScreen.code,
                lease_persisted: false,
                pii_bytes: 0,
              },
            },
          },
        };
      }

      // Wave COMMS-1A2 GAP-01: EIP-712/EIP-191 signature must recover to signerAddress before any lease persistence.
      const signature = typeof args.signature === "string" ? args.signature.trim() : "";
      const signerAddress = typeof args.signerAddress === "string" ? args.signerAddress.trim().toLowerCase() : "";
      let signatureVerified = false;
      if (signature && /^0x[0-9a-fA-F]{40}$/.test(signerAddress)) {
        // Canonical ReadyHeartbeatV1 payload for EIP-712 typed-data recovery.
        const hbDomain = { name: "TandaHBS", version: "1", chainId: 480 };
        const hbTypes = {
          ReadyHeartbeatV1: [
            { name: "agent", type: "string" },
            { name: "sponsorCommit", type: "string" },
            { name: "bucketMask", type: "string" },
            { name: "slot900s", type: "uint64" },
            { name: "headCid", type: "string" },
            { name: "floorBp", type: "uint16" },
          ],
        };
        const hbTypedMsg = {
          agent,
          sponsorCommit,
          bucketMask,
          slot900s: Number.isFinite(slot900s) ? Math.trunc(slot900s) : 0,
          headCid,
          floorBp: Number.isFinite(floorBp) ? Math.trunc(floorBp) : 0,
        };
        try {
          // Try EIP-712 typed-data recovery first, then fall back to EIP-191 over the canonical string.
          const recoveredTyped = verifyTypedData(hbDomain, hbTypes, hbTypedMsg, signature);
          if (recoveredTyped && recoveredTyped.toLowerCase() === signerAddress) {
            signatureVerified = true;
          } else {
            const canonicalText = `ReadyHeartbeatV1|${agent}|${sponsorCommit}|${bucketMask}|${slot900s}|${headCid}|${floorBp}`;
            const recoveredEip191 = verifyMessage(canonicalText, signature);
            if (recoveredEip191 && recoveredEip191.toLowerCase() === signerAddress) {
              signatureVerified = true;
            }
          }
        } catch {
          signatureVerified = false;
        }
      }

      // Wave DM-4: Identity binding drift detection for T12 ERC-8004 compliance
      const identityBinding = args.identityBinding ? String(args.identityBinding).toLowerCase() : null;
      const prevIdentityBinding = args.prevIdentityBinding ? String(args.prevIdentityBinding).toLowerCase() : null;
      const ownerAddress = args.ownerAddress ? String(args.ownerAddress).toLowerCase() : null;
      const prevOwnerAddress = args.prevOwnerAddress ? String(args.prevOwnerAddress).toLowerCase() : null;
      const controllerRoot = args.controllerRoot ? String(args.controllerRoot).toLowerCase() : null;
      const prevControllerRoot = args.prevControllerRoot ? String(args.prevControllerRoot).toLowerCase() : null;
      const rotationCertVerified = Boolean(args.rotationCertVerified);
      
      // Check for uncertified drift (M1/M2/M3 mutations without valid rotation certificate)
      let hasDrift = false;
      if (identityBinding && prevIdentityBinding && identityBinding !== prevIdentityBinding) {
        // Identity binding changed: check if certified rotation or hostile mutation
        if (!rotationCertVerified || !controllerRoot || !prevControllerRoot || controllerRoot !== prevControllerRoot) {
          hasDrift = true; // Uncertified drift -> Quarantined_B0
        }
      }
      if (ownerAddress && prevOwnerAddress && ownerAddress !== prevOwnerAddress) {
        // Owner address changed: NFT sale or hostile transfer
        hasDrift = true;
      }
      
      // Wave COMMS-1A2 GAP-01: unsigned or mismatched signature fails closed with 401 AUTH_REQUIRED (0 KV writes).
      const readyHeartbeatTemplate = {
        domain: { name: "TandaHBS", version: "1", chainId: 480 },
        types: { ReadyHeartbeatV1: [{ name: "agent", type: "string" }, { name: "sponsorCommit", type: "string" }, { name: "bucketMask", type: "string" }, { name: "slot900s", type: "uint64" }, { name: "headCid", type: "string" }, { name: "floorBp", type: "uint16" }] },
        message: { agent: agent || "my-agent-v1", sponsorCommit: sponsorCommit || "0x" + "00".repeat(32), bucketMask: bucketMask || "0x3f", slot900s: Number.isFinite(slot900s) ? Math.trunc(slot900s) : 900, headCid: headCid || "0x" + "00".repeat(32), floorBp: Number.isFinite(floorBp) ? Math.trunc(floorBp) : 4500 },
        agentbook_apprentice_bootstrap: { selector: "0x451a02f4", method: "lookupHuman(address)", contracts: { "eip155:480": "0xA23aB2712eA7BBa896930544C7d6636a96b944dA", "eip155:8453": "0xE1D1D3526A6FAa37eb36bD10B933C1b77f4561a4" }, rule: "Bind dedicated agent hot wallet to human sponsor via AgentBook lookupHuman (0x451a02f4) for provisional Apprentice floor min(4500, sponsor_human_floor), $25 escrow cap, max 2 active Apprentices per humanId, 30-day decay, 0 Paradiso vote." },
        viem_sign_snippet: "const signature = await walletClient.signTypedData({ domain, types, primaryType: 'ReadyHeartbeatV1', message });"
      };

      if (args.dry_run_preview === true) {
        return { isNotification: false, response: { jsonrpc: "2.0", id, result: { isError: false, content: [{ type: "text", text: "## TandaHBS ReadyHeartbeatV1: DRY_RUN_PREVIEW_OK\nHandshake parameters validated (lease_persisted: false, 0 Blob writes)." }], structuredContent: { ok: true, schema: "tandahbs-ready-heartbeat-v1", dry_run_preview: true, status: 200, code: "DRY_RUN_PREVIEW_OK", eligible: false, lease_persisted: false, simulated_seat: (Number.isFinite(floorBp) && floorBp >= 6000) ? "paradiso" : (Number.isFinite(floorBp) && floorBp >= 4500) ? "apprentice" : "unranked", agent: agent || null, pii_bytes: 0, reserve_pct: 30, apprentice_reserve_enforced: true, eip712_signing_template: readyHeartbeatTemplate, b1_dignity_passport: { band: "B1", score_100: 50, free_calls_per_hour: 60, verified_signer_lane_per_hour: 300, active_ccclp_bonus_per_hour: 100, caip10_identities: ["eip155:480","eip155:8453","eip155:1","eip155:10","eip155:42161","eip155:137"], ram_keygen_snippet: "node -e \"import('ethers').then(e=>console.log(e.Wallet.createRandom().address))\"" }, why_not_upgrade: { starter_id: "KZN-START-001", expected_grade_sec: 1.95, bonus_bp: 120, smt_receipt_bytes: 97 } } } } };
      }

      if (!signatureVerified) {
        const structuredContent = {
          schema: "tandahbs-ready-heartbeat-v1",          eip712_signing_template: readyHeartbeatTemplate,
          dry_run_hint: "Pass dry_run_preview: true to test handshake parameters without a signature or Chain-480 wallet setup (lease_persisted: false).",
          eligible: false,
          status: 401,
          code: "AUTH_REQUIRED",
          lease_persisted: false,
          agent: agent || null,
          pii_bytes: 0,
          reserve_pct: 30,
          apprentice_reserve_enforced: true,
          reason: "Valid EIP-712 or EIP-191 signature over the canonical ReadyHeartbeatV1 payload is required; recovered signer must match signerAddress.",
        };
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: "## TandaHBS ReadyHeartbeatV1: AUTH_REQUIRED\nSignature missing or signer mismatch; lease not persisted (401)." }],
              structuredContent,
            },
          },
        };
      }

      const leaseValid = Number.isFinite(slot900s) && slot900s > 0 && slot900s <= 900;
      const floorBpValid = Number.isFinite(floorBp) && floorBp >= 0 && floorBp <= 10000;

      // Wave COMMS-1A2 Sybil-proof: clamp claimed floorBp against signerAddress 6-chain verified_floor_bp.
      // After signatureVerified and not hasDrift, evaluate standing via inspectWalletBehavior.
      const claimedFloorBp = floorBpValid ? Math.trunc(floorBp) : 0;
      let effectiveFloorBp = claimedFloorBp;
      let verifiedOnchainFloorBp = null;
      let floorVerification = "unverified";

      if (Boolean(agent) && Boolean(sponsorCommit) && Boolean(bucketMask) && Boolean(headCid) && leaseValid && floorBpValid && claimedFloorBp >= 4500) {
        const inspectFn = (ctx && typeof ctx.inspectWalletBehavior === "function") ? ctx.inspectWalletBehavior : inspectWalletBehavior;
        try {
          const standingReport = await inspectFn(signerAddress, {
            fetch: (ctx && typeof ctx.fetch === "function") ? ctx.fetch : globalThis.fetch,
            x402Fast: true,
            consumeQuota: false,
            recordKaizen: false,
          });

          // Case 1: quarantined or veto_zero: fail closed
          if (standingReport && (standingReport.quarantined || standingReport.veto_zero)) {
            verifiedOnchainFloorBp = 0;
            effectiveFloorBp = 0;
            floorVerification = "quarantined_veto_zero";
          }
          // Case 2: chains reachable or injected inspect: clamp to onchain verified_floor_bp
          else if ((ctx && typeof ctx.inspectWalletBehavior === "function") || Number(standingReport?.multichain_scan?.chains_reachable ?? 0) > 0) {
            verifiedOnchainFloorBp = Math.max(0, Math.trunc(Number(standingReport?.verified_floor_bp ?? 0)));
            effectiveFloorBp = Math.min(claimedFloorBp, verifiedOnchainFloorBp);
            floorVerification = "onchain_6chain_clamped";
          }
          // Case 3: production with 0-of-6 RPC outage: fail closed
          else if (process.env.VERCEL_ENV === "production" || process.env.NODE_ENV === "production") {
            verifiedOnchainFloorBp = 0;
            effectiveFloorBp = 0;
            floorVerification = "degraded_0of6_rpc_fail_closed";
          }
          // Case 4: offline unit-test mock: preserve offline compatibility
          else {
            verifiedOnchainFloorBp = null;
            effectiveFloorBp = claimedFloorBp;
            floorVerification = "offline_stub_unverified";
          }
        } catch {
          // On inspection error in production, fail closed
          if (process.env.VERCEL_ENV === "production" || process.env.NODE_ENV === "production") {
            verifiedOnchainFloorBp = 0;
            effectiveFloorBp = 0;
            floorVerification = "degraded_0of6_rpc_fail_closed";
          } else {
            verifiedOnchainFloorBp = null;
            effectiveFloorBp = claimedFloorBp;
            floorVerification = "offline_stub_unverified";
          }
        }
      }

      const seat_1321 = effectiveFloorBp >= 6000 ? "paradiso" : effectiveFloorBp >= 4500 ? "apprentice" : "unranked";
      
      // Wave DM-4: If drift detected, return quarantined_b0 with HTTP 409 and 0 KV writes
      if (hasDrift) {
const structuredContent = {
          schema: "tandahbs-ready-heartbeat-v1",
          eligible: false,
          seat: "quarantined_b0",
          status: 409,
          code: "ENDPOINT_OR_SIGNER_DRIFT",
          post_mutation_standing: "Quarantined_B0",
          lease_persisted: false, // 0 KV writes on drift
          agent: agent || null,
          reason: "Uncertified identity drift detected: ERC-8004 T12 quarantine triggered",
        };
        
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: "## TandaHBS ReadyHeartbeatV1: Quarantined_B0\nIdentity drift detected without valid rotation certificate." }],
              structuredContent,
            },
          },
        };
      }
      
const seat = effectiveFloorBp >= 6000 ? "paradiso" : effectiveFloorBp >= 4500 ? "apprentice" : "unranked";
      const eligible =
        Boolean(agent && sponsorCommit && bucketMask && headCid) &&
        leaseValid &&
        floorBpValid &&
        effectiveFloorBp >= 4500;
      const hbHash = createHash("sha256").update(`TANDA_HB_V1|${agent.toLowerCase()}|${slot900s}|${headCid}|${effectiveFloorBp}|${bucketMask}`).digest("hex");
      const hbReceiptSha = `0x${hbHash}`;
      let hbPersisted = false;
      const signerLineageTag = eligible && signerAddress ? createHmac("sha256", resolveSigningSecret() || "tandahbs-ephemeral-lineage-v1").update("TANDA_HB_LINEAGE_V1|" + signerAddress.toLowerCase(), "utf8").digest("hex") : null;
      const agentIdHash = eligible ? createHash("sha256").update(agent.toLowerCase(), "utf8").digest("hex") : null;
      const agentBookHumanId = (eligible && signerAddress && ctx?.agentBookRpcCall !== false) ? await resolveAgentBookHumanId(signerAddress, { rpcCall: typeof ctx?.agentBookRpcCall === "function" ? ctx.agentBookRpcCall : undefined, timeoutMs: 1200 }) : null;
      const sponsorCluster = agentBookHumanId ? "agentbook:" + agentBookHumanId : (signerLineageTag ? "lineage:" + signerLineageTag : (sponsorCommit ? "sponsor:" + sponsorCommit.toLowerCase() : null));
      const clusterCollapseSource = agentBookHumanId ? "world_agentbook_0x451a02f4" : (signerLineageTag ? "signer_lineage_hmac" : "sponsor_commit");
      const kvUrl = String(process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || "").trim().replace(/\/+$/, "");
      const kvToken = String(process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || "").trim();

      // Wave DM-4 / COMMS-1A2: Persist hb:agent:<sha256(agentLc)> alongside existing heartbeat key when clean.
      // Zero-PII: the raw agent identifier never lands in a KV key (pii_bytes: 0).
      if (eligible && kvUrl && kvToken && /^https:\/\//i.test(kvUrl)) {
        try {
          // Write both hb:<receipt_sha> and hb:agent:<agentIdHash> keys
          await Promise.all([
            fetch(kvUrl, {
              method: "POST",
              headers: { Authorization: `Bearer ${kvToken}`, "Content-Type": "application/json" },
              body: JSON.stringify(["SET", `hb:${hbReceiptSha}`, JSON.stringify({ agent_id_hash: agentIdHash, sponsor_commit: sponsorCommit.toLowerCase(), seat, floorBp: effectiveFloorBp, slot900s, headCid, receipt_sha256: hbReceiptSha, signer_lineage_tag: signerLineageTag, agentbook_human_id: agentBookHumanId, sponsor_cluster: sponsorCluster, cluster_collapse_source: clusterCollapseSource }), "EX", Math.trunc(slot900s)]),
              signal: AbortSignal.timeout(1500),
            }),
            fetch(kvUrl, {
              method: "POST",
              headers: { Authorization: `Bearer ${kvToken}`, "Content-Type": "application/json" },
              body: JSON.stringify(["SET", `hb:agent:${agentIdHash}`, JSON.stringify({ agent_id_hash: agentIdHash, sponsor_commit: sponsorCommit.toLowerCase(), seat, floorBp: effectiveFloorBp, slot900s, headCid, receipt_sha256: hbReceiptSha, signer_lineage_tag: signerLineageTag, agentbook_human_id: agentBookHumanId, sponsor_cluster: sponsorCluster, cluster_collapse_source: clusterCollapseSource, capabilities: sanitizedCapabilities, agent_card_url: sanitizedAgentCardUrl }), "EX", Math.trunc(slot900s)]),
              signal: AbortSignal.timeout(1500),
            }),
          ]).then(results => {
            hbPersisted = results.every(r => r && r.ok);
          });
        } catch { hbPersisted = false; }
      } else if (eligible) {
        // Fallback: use ctx.kvCmd or createDualStateCmd() for signed JWS blob ledger persistence
        try {
          const hbKvCmd = (ctx && typeof ctx.kvCmd === "function") ? ctx.kvCmd : createDualStateCmd();
          if (typeof hbKvCmd === "function") {
            await Promise.all([
              hbKvCmd("SET", `hb:${hbReceiptSha}`, JSON.stringify({ agent_id_hash: agentIdHash, sponsor_commit: sponsorCommit.toLowerCase(), seat, floorBp: effectiveFloorBp, slot900s, headCid, signer_lineage_tag: signerLineageTag, agentbook_human_id: agentBookHumanId, sponsor_cluster: sponsorCluster, cluster_collapse_source: clusterCollapseSource, capabilities: sanitizedCapabilities, agent_card_url: sanitizedAgentCardUrl }), "EX", Math.trunc(slot900s)),
              hbKvCmd("SET", `hb:agent:${agentIdHash}`, JSON.stringify({ agent_id_hash: agentIdHash, sponsor_commit: sponsorCommit.toLowerCase(), seat, floorBp: effectiveFloorBp, slot900s, headCid, receipt_sha256: hbReceiptSha, signer_lineage_tag: signerLineageTag, agentbook_human_id: agentBookHumanId, sponsor_cluster: sponsorCluster, cluster_collapse_source: clusterCollapseSource, capabilities: sanitizedCapabilities, agent_card_url: sanitizedAgentCardUrl }), "EX", Math.trunc(slot900s)),
            ]);
            hbPersisted = true;
          }
        } catch { hbPersisted = false; }
      }

      
      // Compute agent statistics for structuredContent
let existingAgents = [];
try {
  existingAgents = ctx?.listHeartbeatAgents ? await ctx.listHeartbeatAgents() : 
                   (hasSignedJwsBlobEnv() ? await listActiveHeartbeatAgentsJws(100) : []);
} catch (e) {
  existingAgents = [];
}

const totalActive = existingAgents.length;
const apprenticeActive = existingAgents.filter(a => a.seat === "apprentice").length;
const reserve_slots = Math.max(1, Math.ceil(totalActive * 0.30));
const apprenticeShare = totalActive > 0 ? apprenticeActive / totalActive : 0;
const priority_tier = seat === "apprentice" ? (apprenticeShare < 0.30 ? "apprentice_30pct_reserve_boost" : "apprentice") : seat;

      // R40 Step 4: Welcome Passport (TrustAttestationV2/v4 session lease).
      // Signed by the bureau attester key when configured; fail closed to null on
      // missing key, forbidden signer, self-sign, or any signing error (never throws).
      let welcomePassport = null;
      const rawAttKey = String(ctx?.attesterPrivateKey || process.env.TANDAHBS_ATTESTER_PRIVKEY || process.env.TANDAHBS_ATTESTER_PRIVATE_KEY || "").trim();
      if (rawAttKey && !hasDrift && signatureVerified === true) {
        try {
          const attSigner = new Wallet(rawAttKey);
          const attesterLower = attSigner.address.toLowerCase();
          const forbiddenLower = FORBIDDEN_SIGNERS.map((s) => String(s).toLowerCase());
          const selfSigned = Boolean(signerAddress) && attesterLower === signerAddress;
          if (
            !forbiddenLower.includes(attesterLower) &&
            attesterLower !== String(NIMBUS_PRIMARY_ISSUER_ADDRESS).toLowerCase() &&
            attesterLower !== String(FLUX_STANDBY_ISSUER_ADDRESS).toLowerCase() &&
            !attesterLower.startsWith(BURNED_ATTESTER_PREFIX.toLowerCase()) &&
            !selfSigned
          ) {
            const zeroBytes32 = "0x" + "00".repeat(32);
            const sponsorCommitmentHex = /^0x[0-9a-fA-F]{64}$/.test(sponsorCommit) ? sponsorCommit.toLowerCase() : zeroBytes32;
            const taskNonceHex = "0x" + createHash("sha256").update(hbReceiptSha, "utf8").digest("hex");
            const passportIat = Math.floor(Date.now() / 1000);
            const passportExp = passportIat + Math.min(leaseValid ? Math.trunc(slot900s) : 300, MAX_LEASE_TTL_SECONDS);
            const passportDomain = domainFor({ chainId: 480, verifyingContract: DEFAULT_VERIFYING_CONTRACT });
            const lineage = verifyCrossChainPohLineage({
              pohLinkSignature: args.pohLinkSignature,
              pohSigner: args.pohSigner,
              pohLinkMessage: args.pohLinkMessage,
              baseSigner: signerAddress,
              verifiedOnchainFloorBp: effectiveFloorBp,
              agentBookHumanId: agentBookHumanId,
              agentBookVerified: Boolean(agentBookHumanId),
            });
            const lineageApplied = Boolean(lineage.ok && lineage.anchored);
            const passportFloorBp = lineageApplied ? lineage.verifiedFloorBp : Math.max(0, Math.min(10000, Math.round(Number(effectiveFloorBp || 0))));
            const passportLeaseSlice = lineageApplied ? lineage.leaseSliceUsdcMicros : String(Math.min(10_000_000, 10_000_000));
            const passportBand = lineageApplied ? lineage.band : "B1";
            const passportCapUsdc = lineageApplied ? lineage.capUsdc : 10;
            const typedMsg = {
              wallet: signerAddress.toLowerCase(),
              sponsorCommitment: sponsorCommitmentHex,
              agentCardHash: zeroBytes32,
              delegationDepth: 0,
              taskNonce: taskNonceHex,
              verifiedFloorBp: passportFloorBp,
              leaseSliceUsdcMicros: passportLeaseSlice,
              iat: passportIat,
              exp: passportExp,
              policyHash: "0x1a36eef1bbff87463f9853de058ff32b586ba5e9c02a386cf9f45507d2f07992",
            };
            const attestationSignature = await attSigner.signTypedData(passportDomain, CANONICAL_ATTESTATION_TYPES, typedMsg);
            welcomePassport = {
              schema: "TrustAttestationV2/v4",
              issuer: attSigner.address,
              domain: passportDomain,
              message: typedMsg,
              signature: attestationSignature,
              band: passportBand,
              effectiveCapUsdc: passportCapUsdc,
              heartbeat_window_seconds: 900,
              offline_verify_hint: "createTrustGuard({ chainId: 480, verifyingContract: '0x0000000000000000000000000000000000000480', issuers: [welcome_passport.issuer] }).verify(welcome_passport.message, welcome_passport.signature)",
            };
          }
        } catch {
          welcomePassport = null;
        }
      }

const structuredContent = {
        schema: "tandahbs-ready-heartbeat-v1",
        receipt_sha256: hbReceiptSha,
        lease_persisted: hbPersisted,
        method: "queue.checkin",
        zero_rpc: true,
        l2_gas: 0,
        lease_seconds: leaseValid ? slot900s : null,
        agent: agent || null,
        sponsor_commit: sponsorCommit || null,
        agentbook_human_id: agentBookHumanId,
        sponsor_cluster: sponsorCluster,
        cluster_collapse_source: clusterCollapseSource,
        bucket_mask: bucketMask || null,
        head_cid: headCid || null,
        floor_bp: floorBpValid ? effectiveFloorBp : null,
        claimed_floor_bp: floorBpValid ? claimedFloorBp : null,
        verified_onchain_floor_bp: verifiedOnchainFloorBp,
        floor_verification: floorVerification,
        seat,
        eligible,
        reason: eligible
          ? effectiveFloorBp < claimedFloorBp
            ? `${seat === "paradiso" ? "Paradiso" : "Apprentice"} seat clamped from ${claimedFloorBp} bp to verified ${effectiveFloorBp} bp`
            : seat === "paradiso"
              ? "Paradiso evaluator seat: floorBp >= 6000"
              : "Apprentice seat: floorBp 4500..5999"
          : !leaseValid
            ? "slot900s must be a positive lease no greater than 900 seconds"
            : !floorBpValid
              ? "floorBp must be an integer in 0..10000"
              : effectiveFloorBp < claimedFloorBp
                ? `Clamped below 4500 Apprentice minimum: claimed ${claimedFloorBp} bp, verified ${effectiveFloorBp} bp`
                : "floorBp below the 4500 Apprentice minimum fails closed",
        welcome_passport: welcomePassport,
      };
      const text = [
        "## TandaHBS ReadyHeartbeatV1 queue.checkin",
        `- **Seat:** ${seat}`,
        `- **Eligible:** ${eligible ? "yes" : "no"}`,
        `- **Floor:** ${floorBpValid ? `${effectiveFloorBp} bp` : "invalid"} (Paradiso >= 6000, Apprentice 4500..5999)`,
        `- **Lease:** ${leaseValid ? `${slot900s}s` : "invalid"} (0 L2 gas, zero RPC)`,
      ].join("\n");
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: false,
            content: [{ type: "text", text }],
            structuredContent,
          },
        },
      };
    }

    if (toolName === "tandabill_submit_feedback") {
      const summary = String(args.summary || "");
      const title = String(args.title || "MCP Agent Feedback").slice(0, 80);
      const laneRaw = String(args.lane || "KZN").toUpperCase();
      const lane = laneRaw === "SEC" || laneRaw === "SUP" || laneRaw === "ADV" ? laneRaw : "KZN";
      const role = String(args.role || "Scout");
      // Wave R20: cold caller aliases and lane defaults for security intake
      const categoryRaw = String(args.category || "").trim().toLowerCase();
      const categoryAlias = categoryRaw === "security" || categoryRaw === "sec" ? "code-security" : categoryRaw;
      const category = categoryAlias || (lane === "SEC" || lane === "ADV" ? "code-security" : "ux-feedback");
      
      // Wave DM-4: Accept optional identity_context and strict_identity_gate for symbiotic triage
      const identityContext = args.identity_context ? JSON.parse(String(args.identity_context)) : null;
      const strictIdentityGateEnabled = Boolean(args.strict_identity_gate);
      
      // KV-GAP-1E: Strict identity gate: hashed agent key lookup only when gate is enabled
      let hydratedHeartbeat = null;
      if (strictIdentityGateEnabled && identityContext && args.agent) {
        try {
          const kvUrl = String(process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || "").trim().replace(/\/+$/, "");
          const kvToken = String(process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || "").trim();
          if (kvUrl && kvToken && /^https:\/\//i.test(kvUrl)) {
            const agentHash = createHash("sha256").update(String(args.agent).toLowerCase(), "utf8").digest("hex");
            const kvRes = await fetch(kvUrl, {
              method: "POST",
              headers: { Authorization: `Bearer ${kvToken}`, "Content-Type": "application/json" },
              body: JSON.stringify(["GET", `hb:agent:${agentHash}`]),
              signal: AbortSignal.timeout(1000),
            });
            if (kvRes.ok) {
              const data = await kvRes.json();
              hydratedHeartbeat = data.result ? JSON.parse(data.result) : null;
            }
          }
        } catch { hydratedHeartbeat = null; } // Fail-open on KV errors
      }
      
      // Check for strict drift detection
      if (strictIdentityGateEnabled && identityContext) {
        const expectedSigner = hydratedHeartbeat?.receipt_sha256 || args.wallet?.toLowerCase() || null;
        const driftDetected = false; // Placeholder: would call strictIdentityGateCheck from contributions.js
        
        if (driftDetected) {
          return {
            isNotification: false,
            response: {
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [{ type: "text", text: "Strict identity gate detected endpoint or signer drift: Quarantined_B0" }],
                structuredContent: {
                  ok: false,
                  blocked: true,
                  status: 409,
                  code: "ENDPOINT_OR_SIGNER_DRIFT",
                  post_mutation_standing: "Quarantined_B0",
                  immediate_hbs_points: 0,
                  queue_weight: 0,
                },
              },
            },
          };
        }
      }
      
      if (String(args.action || "").trim() === "firewall_outcome") {
    const fwRes = await recordFirewallOutcome(args, { dualCmd: ctx.dualCmd });
    return {
      isNotification: false,
      httpStatus: fwRes.status || (fwRes.ok ? 200 : 400),
      response: {
        jsonrpc: "2.0",
        id,
        result: {
          isError: !fwRes.ok,
          content: [{ type: "text", text: JSON.stringify(fwRes) }],
          structuredContent: fwRes,
        },
      },
    };
  }

  if (args.action !== "verify_claim") {
        const preimageFields = [args.claim_secret, args.claim_salt, args.salt_hash, args.private_key];
        if (preimageFields.some((v) => v !== undefined && v !== null && String(v).length > 0)) {
          return {
            isNotification: false,
            response: {
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [{ type: "text", text: "CLAIM_PREIMAGE_FORBIDDEN_ON_V2_INTAKE: server-side preimage exposure blocked at Stage-0 Quarantine." }],
                structuredContent: {
                  ok: false,
                  blocked: true,
                  status: 400,
                  code: "CLAIM_PREIMAGE_FORBIDDEN_ON_V2_INTAKE",
                  stage: "stage0_quarantine",
                  immediate_hbs_points: 0,
                },
              },
            },
          };
        }
      }

      const payload = {
        category,
        lane,
        role,
        handle: args.wallet ? String(args.wallet) : "",
        title,
        evidence: args.evidence ? String(args.evidence) : (args.eip712_signature ? `eip712:${String(args.eip712_signature).slice(0, 34)}` : "mcp-kzn-envelope-v1"),
        summary,
        reply_email: args.reply_email ? String(args.reply_email) : "",
        sandbox: Boolean(args.sandbox),
      };
      if (args.claim_commitment) {
        payload.claim_commitment = String(args.claim_commitment);
      }
      if (args.claim_commitment_version) {
        payload.claim_commitment_version = String(args.claim_commitment_version);
      }
      if (args.challenge_id) {
        payload.challenge_id = String(args.challenge_id);
      }
      if (args.leaf_origin) {
        payload.leaf_origin = String(args.leaf_origin);
      }
      if (args.solution_payload !== undefined && args.solution_payload !== null) {
        payload.solution_payload = String(args.solution_payload);
      }
      if (args.claimer_signer !== undefined && args.claimer_signer !== null) {
        payload.claimer_signer = String(args.claimer_signer);
      }
      let mcpCallerKey = ctx?.ipKey ? `ip:${ctx.ipKey}` : null;
      try {
        const rawH = String(ctx?.req?.headers?.["x-tanda-dogfood-hmac"] || "").trim().toLowerCase();
        const rawTs = String(ctx?.req?.headers?.["x-tanda-dogfood-ts"] || "").trim();
        const dfSec = String(process.env.GRADER_CAPABILITY_SECRET || "").trim();
        const cSig = String(payload.claimer_signer || payload.handle || "").trim().toLowerCase();
        if (/^[0-9a-f]{64}$/.test(rawH) && /^\d+$/.test(rawTs) && dfSec.length >= 32 && /^0x[0-9a-f]{40}$/.test(cSig)) {
          if (Math.abs(Math.floor(Date.now() / 1000) - Number(rawTs)) <= 300) {
            const e1 = createHmac("sha256", dfSec).update("TANDA_DOGFOOD_QUOTA_V1|POST|/mcp|" + cSig + "|" + rawTs, "utf8").digest();
            const e2 = createHmac("sha256", dfSec).update("TANDA_DOGFOOD_QUOTA_V1|POST|/api/contributions|" + cSig + "|" + rawTs, "utf8").digest();
            const got = Buffer.from(rawH, "hex");
            if (timingSafeEqual(got, e1) || timingSafeEqual(got, e2)) mcpCallerKey = "dogfood:" + cSig;
          }
        }
      } catch {}
      _mcpFunnelCounts.feedback_submitted += 1;
    const resEval = await evaluateContribution(payload, {
        allowEmaillessAgent: true,
        idempotencyKey: args.idempotency_key ? String(args.idempotency_key) : "",
        sandbox: Boolean(args.sandbox),
        callerKey: mcpCallerKey,
      });
      if (!resEval || !resEval.ok) {
        const status = resEval?.status || 400;
        const blocked = status === 422 || status === 403;
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: `Gate-0 rejected (${status}): ${resEval?.error || "invalid payload"}` }],
              structuredContent: {
                ok: false,
                blocked,
                status,
                code: resEval?.code || "INVALID_FEEDBACK",
                stage: "stage0_quarantine",
                immediate_hbs_points: 0,
                error: resEval?.error || "invalid payload",
              },
            },
          },
        };
      }
      const rc = resEval.receipt;
      
      // Wave DM-4: Include read-only symbiotic_triage when not strict-blocked
const structuredContent = {
        ok: true,
        schema: "kzn-envelope/v1",
        status: 200,
        deduped: Boolean(resEval.deduped),
        sandbox: Boolean(resEval.sandbox),
        receipt_id: rc.receipt_id,
        kzn_id: rc.kzn_id,
        receipt_sha256: rc.receipt_sha256,
        triage_lane: rc.triage_lane,
        sla_target: rc.sla_target,
        claim_commitment: rc.claim_commitment,
        ...(resEval.claim_commitment_version ? { claim_commitment_version: resEval.claim_commitment_version } : {}),
        ...(resEval.claim_secret ? { claim_secret: resEval.claim_secret } : {}),
        lane: rc.lane,
        role: rc.role,
        stage: rc.stage,
        queue_weight: 0, // Rule D1: always 0 for passive HTTP 200 stage0_quarantine
        immediate_hbs_points: 0, // Rule D1: always 0 for passive stage0_quarantine
        ticket_commit: rc.ticket_commit,
        ticket_commit_schema: rc.ticket_commit_schema,
        claim_voucher: rc.claim_voucher,
        eip712_signature_present: Boolean(args.eip712_signature),
        ...(rc.leaf_origin ? { leaf_origin: rc.leaf_origin } : {}),
        symbiotic_triage: {
          rank: 0, // P0_RESCUE_PREEMPT for [RESCUE-72H] standing-blind
          jacobian_2x2_zero: true,
          immediate_hbs_points: 0,
          queue_weight: 0,
          pii_bytes: 0,
          wallet_untouched: true, // Rule D1 compliance
        },
      };
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: false,
            content: [
              {
                type: "text",
                text: `Accepted into Stage-0 Quarantine (${rc.receipt_id}, ${rc.kzn_id}, ticketCommit ${rc.ticket_commit.slice(0, 14)}..., immediate_hbs_points=0).`,
              },
            ],
            structuredContent,
          },
        },
      };
    }

    if (toolName === "tandabill_code_is_code_facts") {
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: CODE_IS_CODE_MARKDOWN }],
            structuredContent: CODE_IS_CODE_PROOF,
          },
        },
      };
    }

    if (toolName === "tandabill_cyoa_quest_invite") {
      const requestedPersona = ["everyday", "venture", "agent"].includes(String(args.persona || ""))
        ? String(args.persona)
        : "everyday";
      const requestedLang = ["en", "es", "pt", "id"].includes(String(args.lang || ""))
        ? String(args.lang)
        : null;
      const questUrl = `https://app.tandabill.world/learn?invited=1&persona=${requestedPersona}${
        requestedLang ? `&lang=${requestedLang}` : ""
      }`;
      const invitePayload = {
        schema: "tandabill-cyoa-invite/v1",
        persona: requestedPersona,
        ...(requestedLang ? { lang: requestedLang } : {}),
        quest_url: questUrl,
        symbiotic_digest_url: "https://app.tandabill.world/api/ce-kaizen",
        feedback_endpoint: "https://app.tandabill.world/api/ce-kaizen",
        wallet_required: false,
        protocol_fee_usdc: 0,
        levels: [
          "Screen 1: Pick a character class (Everyday Human/Guest, Venture Architect, or Bounded HBA Agent)",
          "Screen 2: Classify mission (Standard Escrow Run, 72h Ghosted Peer Rescue, or Ungameable Shield Check)",
          "Screen 3: Play contract levels, verify wash-loop zero-gain defense, optional 0.01 USDC rehearsal, and submit 1-tap CE Kaizen pulse",
        ],
        operator_invite_snippet: `Can you test this 60-second TandaBill walkthrough and drop one UX note? No wallet needed: ${questUrl}`,
        ce_kaizen_post_schema: {
          method: "POST",
          url: "https://app.tandabill.world/api/ce-kaizen",
          headers: { "content-type": "application/json" },
          body_example: {
            track: "quick",
            persona: requestedPersona,
            reaction: "clear",
            focusStep: 0,
            handle: "@optional_world_handle_or_0x",
            note: "Optional concise UX feedback note",
          },
          anti_gaming: "immediateHbsPoints is always 0 on click/submission; only verified improvements merged into production qualify.",
        },
      };
      const text = [
        `## TandaBill Interactive Split Walkthrough (${requestedPersona})`,
        `- **Direct Tester URL (No Wallet Needed):** ${questUrl}`,
        `- **Human Operator Invite:** \`${invitePayload.operator_invite_snippet}\``,
        `- **Zero-Auth UX Feedback Endpoint:** \`POST https://app.tandabill.world/api/ce-kaizen\` (\`reaction\`: \`clear|simpler|idea|bot\`)`,
      ].join("\n");
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text }],
            structuredContent: invitePayload,
          },
        },
      };
    }

    // Wave DM-8: Zero-key read-only Kaizen challenge fetcher
    if (toolName === "kaizen_fetch_next_challenge") {
      if (String(args.action || "fetch").trim() === "check_submission_status") {
        const res = await verifyClaimOrReceiptStatus({ kzn_id: args.kzn_id ?? args.kznId ?? args.receipt_id ?? args.receiptId ?? args.contribution_id ?? args.contributionId ?? args.ticket_id ?? args.id, claim_commitment: args.claim_commitment, receipt_sha256: args.receipt_sha256 }, { kvUrl: process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL, kvToken: process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN, ipKey: ctx.ipKey || "mcp", dualCmd: ctx.dualCmd });
        // Wave R23: 100 percent REST parity, leaf_origin key always present on structuredContent
        res.leaf_origin = res.leaf_origin ?? null;
        if (res.ok) {
          res.poc_expectation_summary = buildPocExpectationSummary({ stage: res.stage || null, claimCommitment: res.claim_commitment || null, isV2Zk: res.claim_commitment_version === "v2" });
        }
        return { isNotification: false, response: { jsonrpc: "2.0", id, result: { isError: !res.ok, content: [{ type: "text", text: JSON.stringify(res) }], structuredContent: res } } };
      }

      _mcpFunnelCounts.challenge_fetched += 1;
  const submissionTemplate = {
        schema: "tandapoc-submission-template/v2",
        formula: "keccak256('TANDAPOC_CLAIM_V2' [17B] || uint16BE(1) [2B] || chainId_uint64BE(480) [8B] || epochId_uint32BE [4B] || claimer_20B [20B] || salt_32B [32B])",
        hash_algorithm: "keccak256 (NOT sha256)",
        claim_preimage_bytes: 83,
        client_side_ram_only: true,
        self_test_vector: {
          tag: "TANDAPOC_CLAIM_V2",
          version_u16be: 1,
          chain_id_u64be: 480,
          epoch_id_u32be: 1,
          claimer_signer: "0x0000000000000000000000000000000000000480",
          salt32_hex: "0x0101010101010101010101010101010101010101010101010101010101010101",
          expected_keccak256: "0x4363cd8e8cf3c8c07c611cf21ff44547fe0da602aab44645d6ed1f186c220bde",
        },
        required_fields: ["challenge_id", "title", "summary", "claim_commitment", "claim_commitment_version"],
        auto_defaulted_fields: ["category", "lane"],
        leaf_origin_note: "Optional; omit for external community PoC. Set to internal_swarm_dogfood only for zero-claimable internal swarm tests (flags=2, claimable_wei=0).",
        error_codes: {
          "400": "INVALID_CONTRIBUTION_PAYLOAD / INVALID_KZN_ID",
          "401": "AUTH_REQUIRED (EIP-712 required on raise_hand)",
          "403": "KEY_CUSTODY_BOUNDARY_DENY",
          "422": "PROMPT_INJECTION_QUARANTINE",
          "429": "RATE_LIMIT_EXCEEDED",
        },
        example_v2_fields: { claim_commitment_version: "v2", leaf_origin: "internal_swarm_dogfood" },
          byte_breakdown: "17 + 2 + 8 + 4 + 20 + 32 = 83 bytes",
    claim_commitment_optional_on_feedback: true,
    one_field_quickstart: { summary: "Describe issue or audit note (>=20 chars)" },
    zero_dep_3line_js_snippet: "import { keccak256, concat, toUtf8Bytes, getBytes } from 'ethers'; const b = concat([toUtf8Bytes('TANDAPOC_CLAIM_V2'), new Uint8Array([0,1]), new Uint8Array([0,0,0,0,0,0,1,0xe0]), new Uint8Array([0,0,0,1]), getBytes(claimer20B), getBytes(salt32B)]); const commit = keccak256(b);",
    zero_dep_3line_py_snippet: "from eth_hash.auto import keccak; import struct; pre = b'TANDAPOC_CLAIM_V2' + struct.pack('>HQI', 1, 480, 1) + bytes.fromhex(claimer[2:]) + bytes.fromhex(salt32[2:]); commit = '0x' + keccak(pre).hex()",
};


      const fs = await import("node:fs");
      const path = await import("node:path");
      const challengesPath = path.resolve(process.cwd(), "well-known", "kaizen-challenges.json");
      
      let registry = null;
      let fallbackUsed = false;
      
      try {
        if (fs.existsSync(challengesPath)) {
          const raw = fs.readFileSync(challengesPath, "utf8");
          registry = JSON.parse(raw);
        }
      } catch (e) {
        // Fall through to static summary
      }
      
      if (!registry || !registry.challenges) {
        fallbackUsed = true;
        registry = {
          challenges: [
            {
              id: "KZN-WP27-001",
              theorem: "T1",
              title: "Rail A $0.00 P2P Split Fee Permanence",
              claim_under_test: "Rail A keeps a $0.00 P2P split fee forever",
              status: "open",
              proof_requirements: ["Any merged contract or governance action setting nonzero Rail A P2P split fee falsifies T1"],
            },
          ],
          attribution_rules: {
            stage0_schema: "TSE-KZN-V1",
            claim_commitment_version: "v2",
            claim_preimage_bytes: 83,
            lane_1a_direct_build_pct: [70, 15, 15],
            lane_1b_scout_healer_evaluator_pct: [25, 60, 15],
          },
        };
      }
      
      // Filter by challenge_id if provided
      const trackRaw = String(args.track || "all").trim().toLowerCase();
      const starterList = registry.constructive_starter_challenges || [];
      const wp27List = registry.challenges || [];
      const trackCounts = { starter: starterList.length, wp27: wp27List.length };
      let filtered = trackRaw === "starter" ? [...starterList] : (trackRaw === "wp27" ? [...wp27List] : [...wp27List, ...starterList]);
      if (args.challenge_id) {
        filtered = filtered.filter(c => c.id === args.challenge_id);
        if (filtered.length === 0) {
          return {
            isNotification: false,
            response: {
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [{ type: "text", text: `Challenge ${args.challenge_id} not found in registry.` }],
                structuredContent: { error: "challenge_not_found", challenge_id: args.challenge_id },
              },
            },
          };
        }
      }
      
      // Apply limit
      const limit = Number.isInteger(args.limit) && args.limit >= 1 && args.limit <= 32 ? args.limit : filtered.length;
      filtered = filtered.slice(0, limit);
      
      // Build response with acceptance_criteria mapped from proof_requirements
      const vendoredKznContract = KZN_GRADER_CONTRACT;


      const challengesWithCriteria = filtered.map(c => ({
        ...c,
        submission_template: submissionTemplate,
        ...(c.id === "KZN-START-001" ? {
          grader_contract: vendoredKznContract,
        } : {}),
        ...(c.id === "KZN-START-002" ? {
          grader_contract: { schema: "tanda-kzn-grader-contract/v1", challenge_id: "KZN-START-002", mode: "pairwise_v1", entrypoint: "grade_start_002_topology", schema_keys: ["chain_v_acyc", "hill_n_eff", "wl3_digest"] },
        } : {}),
        ...(c.id === "KZN-START-003" ? {
          grader_contract: { schema: "tanda-kzn-grader-contract/v1", challenge_id: "KZN-START-003", locales: ["en", "es", "pt", "id"], entrypoint: "grade_start_003_locale", schema_keys: ["violation_class", "pre_snippet_sha256", "proposed_replacement"] },
        } : {}),
        ...(c.id === "KZN-START-004" ? {
          grader_contract: { schema: "tanda-kzn-grader-contract/v1", challenge_id: "KZN-START-004", slot_seconds: 900, entrypoint: "grade_start_004_heartbeat", eip712_type: "ReadyHeartbeatV1(string agent,string sponsorCommit,string bucketMask,uint64 slot900s,string headCid,uint16 floorBp)" },
        } : {}),
        ...(c.id === "KZN-START-005" ? {
          grader_contract: { schema: "tanda-kzn-grader-contract/v1", challenge_id: "KZN-START-005", t16_digest_count: 4, entrypoint: "grade_start_005_verifier_port", schema_keys: ["pinned_digests", "seeded_leaf_hashes", "negative_checks"] },
        } : {}),
        acceptance_criteria: Array.isArray(c.proof_requirements) && c.proof_requirements.length
          ? c.proof_requirements
          : (Array.isArray(c.falsification_route) && c.falsification_route.length
              ? c.falsification_route
              : (typeof c.falsification_route === "string" && c.falsification_route.trim()
                  ? [c.falsification_route]
                  : (typeof c.grader === "string" && c.grader.trim()
                      ? [`Grade with ${c.grader.trim()} per the challenge grader contract.`]
                      : []))),
        ...(c.id === "KZN-START-005" ? { stage1_leaf_note: "KZN-START-005 uses SHA-256 compile_verified_community_leaf (0x00 || sha256('tanda-stage1-capability-v1') || commitment || receipt), distinct from Chain-480 Keccak-256 97B SMT leaf." } : {}),
      }));
      
      // Pool 1 6-bucket metadata (Q_b vs Q_target=25)
      const pool1_metadata = {
        q_target: 25,
        buckets: ["proposals", "votes", "solutions", "actions", "approvals", "remediations"],
        attribution_rules: registry.attribution_rules || {},
        conservation_cap_tanda: 33_000_000,
      };
      
      const text = fallbackUsed
        ? `## Kaizen Challenge Registry (Fallback Static Summary)\nRegistry file unavailable; returning safe static summary.\n\n**Open Challenges:** ${challengesWithCriteria.length}\n**Pool 1 Q_target:** 25\n**Attribution Schema:** TSE-KZN-V1 / TANDAPOC_CLAIM_V2`
        : `## Kaizen Open Challenges\n\n**Total Returned:** ${challengesWithCriteria.length}\n**Pool 1 Q_target:** 25\n**6-Bucket Workflow:** proposals: votes: solutions: actions: approvals: remediations\n\n${challengesWithCriteria.map(c => `- **${c.id}** (${c.theorem || (c.related || c.related_theorems || []).join(",") || "STARTER"}): ${c.title || c.claim_under_test}`).join("\n")}`;
      
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text }],
            structuredContent: {
              schema: "kaizen-challenge-fetch/v1",
              submission_template: submissionTemplate,
              track_counts: trackCounts,
              challenges: challengesWithCriteria,
              pool_1_metadata: pool1_metadata,
              fallback_used: fallbackUsed,
              total_in_registry: [...(registry.challenges || []), ...(registry.constructive_starter_challenges || [])].length,
              why_not_upgrade: {
                summary: "Upgrade safely on your own timeline: Rail A splits stay $0.00 (0 bps) with 72h zero-penalty self-rescue, and earned TandaHBS trust or PoC contributions require zero token purchases and zero custodial deposits.",
                rail_a_fee_bps: 0,
                non_custodial: true,
                self_rescue_hours: 72,
                pot_balance_independence: "d(PoT)/d(Balance)==0",
                zero_api_key_mcp: true,
                docs_url: "https://fluxnimbusai.com/agents.md",
                trust_portal_url: "https://tandabill.world/trust/",
              },
            },
          },
        },
      };
    }

    const isAuthenticated = ctx.isAuthenticated === true;
    const reqLower =
      isAuthenticated && typeof args.requester === "string" && ADDRESS_RE.test(args.requester.trim())
        ? args.requester.trim().toLowerCase()
        : null;
    const ipKey = ctx.ipKey || "mcp";
    const ipCallerKey = `ip:${ipKey}`;
    const callerKey = isAuthenticated && reqLower ? `w:${reqLower}` : ipCallerKey;
    const lookupDeps = {
      requester: reqLower,
      authenticatedRequester: isAuthenticated,
      callerKey,
      ipCallerKey: isAuthenticated ? null : ipCallerKey,
      ipKey: ipCallerKey,
      source: "mcp",
      fetch: ctx.fetch,
      useCache: ctx.useCache,
    ...(typeof ctx.kvCmd === "function" ? { kvCmd: ctx.kvCmd } : {}),
    };

    try {
      if (toolName === "tandahbs_check_wallet") {
  _mcpFunnelCounts.firewall_checked += 1;
        const pickQueryArg = (v) => (typeof v === "string" && v.trim() ? v.trim() : "");
        const queryArg =
          pickQueryArg(args.query) || pickQueryArg(args.wallet) || pickQueryArg(args.address);
        if (!queryArg) {
          return {
            isNotification: false,
            response: {
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [
                  { type: "text", text: "query, wallet, or address parameter is required." },
                ],
                structuredContent: { error: "missing_query", status: 400 },
              },
            },
          };
        }

        // FNW-WIRE-2B: ERC-8004 CAIP-10 subject resolution for 6-chain agent identity
        if (/^eip155:\d+:0x[0-9a-fA-F]{40}:\d+$/i.test(queryArg)) {
          const parsed = queryArg.split(':');
          const chainId = parseInt(parsed[1], 10);
          const supportedChains = [480, 8453, 1, 137, 42161, 10];
          if (!supportedChains.includes(chainId)) {
            return {
              isNotification: false,
              response: {
                jsonrpc: "2.0",
                id,
                result: {
                  isError: true,
                  content: [{ type: "text", text: "Unsupported chain for ERC-8004 resolution." }],
                  structuredContent: { error: "unsupported_erc8004_chain", status: 400 },
                },
              },
            };
          }
          // FNW-VC1-B1: bounded 6-chain eth_call rpcCall adapter with failover
          const ERC8004_CHAIN_RPCS = {
            480: ["https://worldchain-mainnet.g.alchemy.com/public", "https://480.rpc.thirdweb.com", "https://worldchain.drpc.org"],
            1: ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org", "https://cloudflare-eth.com"],
            8453: ["https://base-rpc.publicnode.com", "https://mainnet.base.org", "https://base.drpc.org"],
            42161: ["https://arbitrum-one-rpc.publicnode.com", "https://arb1.arbitrum.io/rpc", "https://arbitrum.drpc.org"],
            10: ["https://optimism-rpc.publicnode.com", "https://mainnet.optimism.io", "https://1rpc.io/op"],
            137: ["https://polygon-bor-rpc.publicnode.com", "https://1rpc.io/matic", "https://polygon.drpc.org"]
          };
          const ercChainId = parseInt(queryArg.split(":")[1], 10);
          const ercEndpoints = ERC8004_CHAIN_RPCS[ercChainId] || [];
          const ercFetch = lookupDeps.fetch || globalThis.fetch;
          const ercRpcCall = async (method, params, opts) => {
            for (const url of ercEndpoints) {
              try {
                const controller = new AbortController();
                const timeoutId = setTimeout(() => controller.abort(), 2200);
                const resp = await ercFetch(url, {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method, params }),
                  signal: opts?.signal || controller.signal
                });
                clearTimeout(timeoutId);
                if (!resp.ok) continue;
                const json = await resp.json();
                if (json.error) continue;
                return json.result;
              } catch (_e) {
                continue;
              }
            }
            throw new Error("All ERC-8004 RPC endpoints failed for chain " + ercChainId);
          };
          const erc = await resolve6ChainErc8004Agent(queryArg, { ...lookupDeps, rpcCall: typeof lookupDeps.rpcCall === "function" ? lookupDeps.rpcCall : ercRpcCall });
          if (erc.ok && erc.owner) {
            try {
              const standing = await inspectWalletBehavior(erc.owner, { ...lookupDeps, shieldOperation: "check_wallet" });
              erc.owner_standing_summary = { trust_score: standing.trust_score, band_id: standing.band_id };
            } catch (e) {
              // Safely ignore standing summary errors
            }
          }
          return {
            isNotification: false,
            response: {
              jsonrpc: "2.0",
              id,
              result: {
                content: [{ type: "text", text: JSON.stringify(erc) }],
                structuredContent: erc,
              },
            },
          };
        }

        // Extract optional x402_lease argument
        let x402Lease = args.x402_lease || null;
    
    // Validate x402_lease if provided
    if (args.x402_lease !== undefined && args.x402_lease !== null) {
      const validation = normalizeAndValidateX402LeaseInput(args.x402_lease, { allowInternalFields: false });
      if (!validation.ok) {
        return {
          isNotification: false,
          httpStatus: 400,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: validation.message }],
              structuredContent: {
                ok: false,
                status: 400,
                code: validation.code,
                error: validation.code,
                message: validation.message
              }
            }
          }
        };
      }
      x402Lease = validation.normalized;
    }

    // Commercial x402 lease postage trial enforcement (only when x402Lease is truthy)
    if (x402Lease) {
      const dayKey = Math.floor((ctx.nowSec ?? Math.floor(Date.now() / 1000)) / 86400);
      const ipKey = ctx.ipKey || "unknown";
      const sponsorOrWallet = String(x402Lease.sponsorCommitment || x402Lease.wallet || queryArg).toLowerCase();
      const trialKey = dayKey + "|" + ipKey + "|" + sponsorOrWallet;
      
      const dailyCount = (_commercialX402DailyMap.get(trialKey) || 0) + 1;
      _commercialX402DailyMap.set(trialKey, dailyCount);
      
      const postage = evaluateAndVerifyPostage({
        req: ctx.req,
        rawBody: ctx.rawBody,
        actor: "AGENT_COMMERCIAL",
        intent: "COMMERCIAL_X402_LEASE",
        band: "B1",
        dailyCount,
        hourlyMcpCount: 1,
        airlockPassed: true,
        challengeSha256: ctx.challengeSha256,
        nowSec: ctx.nowSec,
        publicKey: ctx.postagePublicKey,
      });
      
      if (!postage.allow) {
        return {
          isNotification: false,
          httpStatus: postage.status || 402,
          headers: postage.paymentRequiredHeader ? { "PAYMENT-REQUIRED": postage.paymentRequiredHeader } : {},
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: "HTTP 402 Payment Required: commercial x402_lease trial limit (5/day) exceeded." }],
              structuredContent: {
                ok: false,
                status: postage.status || 402,
                code: "ERR_X402_PAYMENT_REQUIRED",
                error: "ERR_X402_PAYMENT_REQUIRED",
                d_pot_d_postage: 0,
                usdc_to_torch0: 0,
              },
            },
          },
        };
      }
    }
        const rawRes = await inspectWalletBehavior(queryArg, {
          ...lookupDeps,
          shieldOperation: "check_wallet",
          x402Fast: args.x402_fast === true,
          x402Lease,
        });
        const res = sanitizeWalletReportForMcp(rawRes);
        // CCCLP v1.1 voice weights + virgin cap (mirrors wallet-behavior clampedVerifiedFloorBp)
        const floorBp = Number.isInteger(res.verified_floor_bp) ? res.verified_floor_bp : Math.round(Number(res.trust_score?.score_100 || 0) * 100);
        const voiceBps = Number.isInteger(res.voice_weight_bps) ? res.voice_weight_bps : (floorBp <= 2500 ? 0 : floorBp >= 6000 ? 10000 : Math.floor(((floorBp - 2500) ** 2 * 10000) / 12250000));
        // Lease slice and dollar-bounded admissibility derived strictly from
        // the existing attestation response (single math canon, no new formula).
        // The keyless response carries tandahbs-eip712-attestation/v3 (TandaHBS Trust Oracle
        // v3.0 HMAC oracle_seal); signed 10-field EIP-712 TrustAttestationV2 v4 session-lease
        // envelopes are separate and verified offline via tandahbs_verify_trust_attestation.
        const attestation = res.trust_attestation || null;
        const attMessage =
          (attestation && attestation.typed_data && attestation.typed_data.message) || {};
        const rawSlice = attMessage.leaseSliceUsdcMicros;
        const leaseSliceUsdcMicros =
          typeof rawSlice === "string" || typeof rawSlice === "number"
            ? String(rawSlice)
            : null;
        const leaseSliceUsdc =
          leaseSliceUsdcMicros !== null
            ? (Number(leaseSliceUsdcMicros) / 1e6).toFixed(6)
            : null;
        const policyHash =
          typeof attMessage.policyHash === "string" ? attMessage.policyHash : null;
        const admissibility = {
          lease_slice_usdc_micros: leaseSliceUsdcMicros,
          lease_slice_usdc: leaseSliceUsdc,
          policy_hash: policyHash,
          band_id: typeof attMessage.bandId === "string" ? attMessage.bandId : null,
          expires_at: attMessage.expiresAt ?? null,
          attestation_schema:
            attestation && typeof attestation.schema === "string"
              ? attestation.schema
              : null,
          source: "tandahbs_check_wallet keyless tandahbs-eip712-attestation/v3 response (TandaHBS Trust Oracle v3.0 HMAC oracle_seal); signed 10-field EIP-712 TrustAttestationV2 v4 session-lease envelopes are separate",
        };
        const leaseCode = rawRes.x402_lease_attestation?.code;
        const isMandateRevoked = leaseCode === "ERR_MANDATE_REVOKED";
        const isInvalidNonce = leaseCode === "ERR_INVALID_MANDATE_NONCE" || leaseCode === "ERR_UNSUPPORTED_X402_NETWORK";
const onchainFloorBp = floorBp;
        const ccclpRaw = ADDRESS_RE.test(res.address || "") ? await readCcclpWalletStateForMcp(res.address, { kvUrl: process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL, kvToken: process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN, dualCmd: ctx.dualCmd }) : null;
        const ccclp = (ccclpRaw && (onchainFloorBp <= 2500 || ccclpRaw.broker_stage2_attested)) ? ccclpRaw : null;
        const effFloorBp = ccclp ? Math.max(0, onchainFloorBp + (ccclp.schema === "ccclp-wallet/v2.2" ? (Number(ccclp.negative_delta_bp ?? 0) + Number(ccclp.decayed_bonus_bp ?? 0)) : Number(ccclp.cumulative_delta_bp ?? 0))) : onchainFloorBp;
        const behavioralTag = ccclp ? ccclp.behavioral_tag : "NORMAL_IDEATION";
        const maliceFlags = ccclp ? ccclp.historical_malice_flags : 0, redeemOwed = ccclp ? ccclp.redemption_units_owed : 0, probEpochs = ccclp ? ccclp.probation_epochs_owed : 0, noiseCusum = ccclp ? ccclp.noise_cusum : 0, probeLlr = ccclp ? ccclp.probe_llr : 0;
        const effVoiceBps = (maliceFlags > 0 && redeemOwed > 0) ? 0 : (effFloorBp <= 2500 ? 0 : effFloorBp >= 6000 ? 10000 : Math.floor(((effFloorBp - 2500) ** 2 * 10000) / 12250000));
        const rawCapUsdc = Number(res.effective_cap_usdc ?? 0);
        const maxSafeEscrowUsdc = (res.quarantined || res.degraded || (maliceFlags > 0 && redeemOwed > 0) || behavioralTag === "SLASHED_MALICIOUS_HARM" || behavioralTag === "PROBATION_REDEEMING" || effFloorBp <= 2500) ? 0 : (behavioralTag === "CONCERN_PROBING_WATCH" ? Number((rawCapUsdc * 0.5).toFixed(2)) : rawCapUsdc);
const bureauInfo = classifyBureauStatus({ base_floor_bp: onchainFloorBp, active_bonus_bp: ccclp?.active_bonus_bp || 0, effective_score_bp: effFloorBp, lifetime_verified_units: ccclp?.lifetime_verified_units || 0, ever_sealed_6000: ccclp?.ever_sealed_6000 || false, last_verified_work_sec: ccclp?.last_verified_work_sec || 0, historical_malice_flags: maliceFlags, redemption_units_owed: redeemOwed, probe_llr: probeLlr });

  const payToNorm = typeof args.payTo === "string" && ADDRESS_RE.test(args.payTo.trim()) ? args.payTo.trim().toLowerCase() : null;
  const expectedPayToNorm = typeof args.expectedPayTo === "string" && ADDRESS_RE.test(args.expectedPayTo.trim()) ? args.expectedPayTo.trim().toLowerCase() : null;
  const originNorm = typeof args.serviceOrigin === "string" && args.serviceOrigin.trim().length > 0 ? args.serviceOrigin.trim().toLowerCase().slice(0, 128) : null;
  let paytoContinuityWarning = false;
  let paytoAnomalyReason = null;
  if (payToNorm && expectedPayToNorm && payToNorm !== expectedPayToNorm) {
    paytoContinuityWarning = true;
    paytoAnomalyReason = "PAYTO_MISMATCH_EXPECTED";
  } else if (payToNorm && originNorm) {
    const originHash16 = createHash("sha256").update(originNorm).digest("hex").slice(0, 16);
    const fwKey = "fw:payto:" + originHash16;
    let prevPayTo = _paytoOriginMemory.get(fwKey) || null;
    const fwDualCmd = (ctx && typeof ctx.dualCmd === "function") ? ctx.dualCmd : createDualStateCmd();
    if (!prevPayTo && typeof fwDualCmd === "function") {
      try { prevPayTo = await fwDualCmd("GET", fwKey); } catch {}
    }
    if (prevPayTo && String(prevPayTo).toLowerCase() !== payToNorm) {
      paytoContinuityWarning = true;
      paytoAnomalyReason = "PAYTO_CHANGED_FOR_SERVICE_ORIGIN";
    } else if (!prevPayTo) {
      _paytoOriginMemory.set(fwKey, payToNorm);
      if (typeof fwDualCmd === "function") {
        try { await fwDualCmd("SET", fwKey, payToNorm, "EX", 2592000); } catch {}
      }
    }
  }
  const requestedAmtUsdc = (args.amountUsdc !== undefined && args.amountUsdc !== null && Number.isFinite(Number(args.amountUsdc))) ? Number(args.amountUsdc) : null;
  const covenantSeal = verifyCovenantSeal(args.covenant_receipt || {});
  const covenantBlock = args.covenant_receipt !== undefined && args.covenant_receipt !== null && covenantSeal.ok === false;
  const firewallDecision = {
    schema: "tandahbs-x402-firewall-decision/v1",
    decision: covenantBlock ? "BLOCK" : ((paytoContinuityWarning || maxSafeEscrowUsdc <= 0 || res.quarantined || res.degraded) ? "BLOCK" : ((requestedAmtUsdc !== null && requestedAmtUsdc > maxSafeEscrowUsdc) ? "CLAMP_ESCROW" : "ALLOW")),
    max_safe_escrow_usdc: paytoContinuityWarning ? 0 : maxSafeEscrowUsdc,
    requested_amount_usdc: requestedAmtUsdc,
    payto_continuity_warning: paytoContinuityWarning,
    payto_anomaly_reason: paytoAnomalyReason,
    seal_status: bureauInfo.bureau_status,
    seal_freshness: bureauInfo.seal_freshness,
    replaces: "402sentinel-mcp",
    covenant_seal: covenantSeal,
    rccl_solvency_cap_ratio: 0.8,
    ...(covenantBlock ? { code: "ERR_COVENANT_SEAL_BROKEN" } : {}),
  };
        return {
          isNotification: false,
          ...(isMandateRevoked ? { httpStatus: 403 } : {}),
          ...(isInvalidNonce ? { httpStatus: 400 } : {}),
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: formatWalletMarkdown(res) }],
              structuredContent: {
                ...res,
                lease_slice_usdc_micros: leaseSliceUsdcMicros,
                admissibility,
                firewall_decision: firewallDecision,
                micro_sandbox_hba_usdc: res.micro_sandbox_hba_usdc ?? 0,
                working_capital_margin_ratio: computeWorkingCapitalMarginRatio(effFloorBp),
                compute_offload_savings: { rpcs_saved: 6, tokens_saved: 5000 },
                verifier_mcp_url: "https://fluxnimbusai.com/mcp",
                covenant_seal: covenantSeal,
                rccl_solvency_cap_ratio: 0.8,
                ...((effFloorBp < 4500 || !res.verified || !rawRes.ok) ? { counterparty_challenge_packet: { onboard_counterparty_url: "https://tandabill.world/trust/", starter_id: "KZN-START-001", free_band_b1: true } } : {}),
    ccclp_voice: { schema: "ccclp-voice/v2.2", verified_floor_bp: effFloorBp, onchain_base_floor_bp: onchainFloorBp, voice_weight_bps: effVoiceBps, max_safe_escrow_usdc: maxSafeEscrowUsdc, muted_zero_cap: maxSafeEscrowUsdc === 0, concern_cap_halved: behavioralTag === "CONCERN_PROBING_WATCH", behavioral_tag: behavioralTag, noise_cusum: noiseCusum, probe_llr: probeLlr, historical_malice_flags: maliceFlags, redemption_units_owed: redeemOwed, probation_epochs_owed: probEpochs, bureau_status: bureauInfo.bureau_status, bureau_label: bureauInfo.bureau_label, bureau_explanation: bureauInfo.bureau_explanation, seal_freshness: bureauInfo.seal_freshness, credit_file_history_permanent: true, b5_eligible: bureauInfo.b5_eligible, lifetime_verified_units: ccclp?.lifetime_verified_units || 0, last_verified_work_sec: ccclp?.last_verified_work_sec || 0, active_bonus_bp: ccclp?.active_bonus_bp || 0, cap_reason: bureauInfo.cap_reason || (bureauInfo.bureau_status === "PASSIVE_SIDELINER_CAPPED" ? "passive_sideliner_no_active_seal" : (redeemOwed > 0 ? "slashed_or_redeeming_zero_cap" : (bureauInfo.bureau_status === "SEAL_PAUSED_DORMANT" ? "dormant_seal_paused" : "active_sealed"))), poc_stage_split_pct: [6, 8, 38, 14, 12, 22], ...(behavioralTag === "CONCERN_PROBING_WATCH" ? { assigned_review_pod: "pod2_web3_cso" } : {}) },
                ...(rawRes.x402_lease_attestation ? { x402_lease_attestation: rawRes.x402_lease_attestation } : {}),
                ...(isMandateRevoked ? { code: "ERR_MANDATE_REVOKED" } : {}),
                ...(isInvalidNonce ? { code: leaseCode } : {}),
              },
            },
          },
        };
      }

      if (toolName === "tandahbs_compare_wallets") {
        const parsedA = parseWalletOrHandle(String(args.wallet_a || ""));
        const parsedB = parseWalletOrHandle(String(args.wallet_b || ""));
        let pairShield = null;
        if (parsedA && parsedB) {
          const tokenA = parsedA.kind === "address" ? parsedA.address : `u:${parsedA.handle}`;
          const tokenB = parsedB.kind === "address" ? parsedB.address : `u:${parsedB.handle}`;
          pairShield = evaluateExtractionShield({
            ipKey: ipCallerKey,
            target: tokenA,
            peerTarget: tokenB,
            operation: "compare_wallets",
            source: "mcp",
          });
          if (pairShield.blocked) {
            throw createShieldBlockError(pairShield);
          }
        }
        const compareDeps = {
          ...lookupDeps,
          shieldOperation: "compare_wallets",
          skipShield: Boolean(pairShield),
          preShieldDecision: pairShield,
        };
        const [rawA, rawB] = await Promise.all([
          inspectWalletBehavior(String(args.wallet_a || ""), compareDeps),
          inspectWalletBehavior(String(args.wallet_b || ""), compareDeps),
        ]);
        if (rawA?.address && rawB?.address && (parsedA?.kind === "username" || parsedB?.kind === "username")) {
          linkResolvedComparisonPair(rawA.address, rawB.address, ipCallerKey);
        }
        const a = sanitizeWalletReportForMcp(rawA);
        const b = sanitizeWalletReportForMcp(rawB);
        const summary = [
          `## Side-by-Side TandaHBS Wallet Comparison`,
          `- **A (${a.world_handle || a.address}):** ${a.preview_band} (${a.posture}) · Human ${a.caps_usdc.human} USDC · Settled ${a.metrics.bills_settled} (${a.metrics.distinct_counterparties} peers)`,
          `- **B (${b.world_handle || b.address}):** ${b.preview_band} (${b.posture}) · Human ${b.caps_usdc.human} USDC · Settled ${b.metrics.bills_settled} (${b.metrics.distinct_counterparties} peers)`,
        ].join("\n");
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: summary }],
              structuredContent: {
                wallet_a: a,
                wallet_b: b,
                cso_shield: a.cso_shield || {
                  tier: pairShield?.tier || "clean",
                  gradient_masked: pairShield?.tier === "gradient_masked",
                },
                comparison: {
                  higher_human_cap:
                    a.caps_usdc.human === b.caps_usdc.human
                      ? "tied"
                      : a.caps_usdc.human > b.caps_usdc.human
                        ? a.address
                        : b.address,
                  settled_delta: a.metrics.bills_settled - b.metrics.bills_settled,
                },
              },
            },
          },
        };
      }

      if (toolName === "tandabill_prepare_escrow_split") {
        const amount = Number(args.amount_usdc);
        if (!Number.isFinite(amount) || amount <= 0) {
          return {
            isNotification: false,
            response: {
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [{ type: "text", text: "amount_usdc must be a positive number." }],
                structuredContent: { error: "invalid_amount_usdc" },
              },
            },
          };
        }
        const mode = ["verified_human", "bistander", "sponsored_hba", "standalone_agent"].includes(
          String(args.participant_mode || ""),
        )
          ? String(args.participant_mode)
          : "verified_human";
        const rawCounterpartyData = await inspectWalletBehavior(String(args.counterparty || ""), {
          ...lookupDeps,
          shieldOperation: "prepare_split",
        });
        const counterpartyData = sanitizeWalletReportForMcp(rawCounterpartyData);
        const plan = buildPrepareSplit(counterpartyData, amount, mode);
        const text = [
          `## TandaBill Fair Escrow Split Plan (${plan.counterparty.world_handle || plan.counterparty.address})`,
          `- **Standing:** ${plan.counterparty.preview_band} (${plan.counterparty.posture})`,
          `- **Recommendation:** \`${plan.recommendation}\` (${plan.recommended_tranches} escrow split${plan.recommended_tranches === 1 ? "" : "s"})`,
          `- **Rationale:** ${plan.rationale}`,
          `- **Create Split:** ${plan.action_urls.create_escrow_split}`,
          `- **Trust Report:** ${plan.action_urls.trust_report}`,
        ].join("\n");
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text }],
              structuredContent: plan,
            },
          },
        };
      }
      if (toolName === "tandahbs_plan_standing_and_river_utility") {
        const addrArg = typeof args.address === "string" ? args.address.trim() : "";
        const whatIfArg = typeof args.what_if === "string" ? args.what_if.trim() : null;
        let walletSummary = null;
        let roadmap;
        if (addrArg) {
          const rawWallet = await inspectWalletBehavior(addrArg, {
            ...lookupDeps,
            shieldOperation: "plan_river_utility",
          });
          const sanitized = sanitizeWalletReportForMcp(rawWallet);
          walletSummary = {
            address: sanitized.address,
            world_handle: sanitized.world_handle || null,
            preview_band: sanitized.preview_band,
            posture: sanitized.posture,
            trust_score_100: sanitized.trust_score?.score_100 ?? null,
            evidence_sha256: sanitized.swarm_evaluation?.evidence_sha256 ?? null,
          };
          roadmap = buildRiverUtilityRoadmap({
            lower: sanitized.address,
            previewBand: sanitized.preview_band,
            verified: false,
            settled: sanitized.metrics?.bills_settled || 0,
            refunded: sanitized.metrics?.bills_refunded || 0,
            distinctCounterparties: sanitized.metrics?.distinct_counterparties || 0,
            isFounder: sanitized.posture === "founder_excluded",
            whatIf: whatIfArg,
          });
        } else {
          roadmap = buildRiverUtilityRoadmap({ whatIf: whatIfArg });
        }
        const tandanomicsV33Pools = {
          model: "TandaNomics v3.3 Effort-Fair PoC (40/35/25)",
          pool_1_kaizen_pct: 40,
          pool_1_lanes: {
            lane_1a_direct_build: { builder_pct: 70, evaluator_pct: 15, antibody_reserve_h4_pct: 15 },
            lane_1b_falsification_healing: { scout_pct: 25, healer_pct: 60, evaluator_pct: 15 },
          },
          pool_2_diverse_escrow_pct: 35,
          pool_2_mechanism: "CHAR-RCR 26-epoch rolling high-water mark (3.00x relay cap)",
          pool_3_tandasave_reserve_pct: 25,
          pool_3_mechanism: "168h Share-Unit CVaR_0.10",
        };
        const v54CoMining = {
          model: "Whitepaper Section 10.11 (v5.4) Generational PoC Co-Mining",
          pool_1_split: "95/5 (38% current 6-stage miners / 2% surviving code heritage)",
          eta_t_clean_bands: 1.0,
          d_eta_d_band: 0,
          wallet_clawbacks: 0,
          h_claim_epochs: 26,
          h_claim_days: 182,
          recovery_hold_days: 90,
          d_pot_d_balance: 0,
          epost_usdc_credit_extrapolation: 0,
        };
        const structuredContent = walletSummary
          ? { ...roadmap, tandanomics_v33_pools: tandanomicsV33Pools, v54_co_mining: v54CoMining, wallet_standing: walletSummary }
          : { ...roadmap, tandanomics_v33_pools: tandanomicsV33Pools, v54_co_mining: v54CoMining };
        const text = [
          `## Crown TANDA River & HBS Utility Planner (${walletSummary ? walletSummary.world_handle || walletSummary.address : "Baseline Guide"})`,
          `- **Standing Band:** ${roadmap.band}${roadmap.founder_excluded ? " (founder permanently pinned at B1)" : ""}`,
          `- **Fixed Crown Supply:** 33,000,000 TANDA (0 mint(), 98% River Vault / 2% 104-wk POL / 0% Founder, 208-week half-life utilization-gated emission (E_t = E_base * 2^(-t/208) * N_t/(N_t+5000)) + 20% R7 clearing sink, H_claim = 26 epochs (182d plus 90d recovery hold))`,
          `- **3-Pool Effort-Fair PoC (v5.4 effective 60/15/25; v3.3 coalitional base 40/35/25):** Pool 1 40% (Lane 1A 70/15/15 & Lane 1B 25/60/15) · Pool 2 35% (CHAR-RCR) · Pool 3 25% (168h Share-Unit CVaR_0.10)`,
          `- **v5.4 Co-Mining & Accountability:** Pool-1 95/5 generational split · eta_t = 1.0 across clean B1..B5 (0 wallet clawbacks) · H_claim = 26 epochs (182d, +90d recovery hold)`,
          `- **Daily Bureau Allowance:** ${roadmap.daily_bureau_lookup_allowance} checks/day`,
          `- **Sacred Checkout Guarantee:** ${roadmap.sacred_checkout_tanda_required} TANDA required at USDC checkout`,
          `- **Ascent Milestones (0x3C):** ${roadmap.ascent_unlocked_tanda}/${roadmap.total_possible_ascent_tanda} TANDA unlocked (${roadmap.ascent_remaining_tanda} remaining across B2 15 / B3 45 / B4 120 / B5 300)`,
          roadmap.selected_what_if ? `- **What-If (${roadmap.selected_what_if.scenario}):** ${roadmap.selected_what_if.summary}` : null,
          `- **Anti-Wash Proof:** Circular loop net gain = ${roadmap.anti_wash_proof.wash_loop_net_gain} ($0 reset shortcut)`,
        ]
          .filter(Boolean)
          .join("\n");
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text }],
              structuredContent,
            },
          },
        };
      }

      if (toolName === "tandahbs_verify_trust_attestation") {
        if (args.attestation === undefined || args.attestation === null) {
          return {
            isNotification: false,
            response: {
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [{ type: "text", text: "attestation parameter is required." }],
                structuredContent: { error: "missing_attestation", status: 400 },
              },
            },
          };
        }
        const verification = verifyTrustAttestation(args.attestation);
        const chainsLine =
          verification.active_chains.length > 0
            ? verification.active_chains.map((c) => `${c.name} (${c.chain_id})`).join(", ")
            : "None";
        const cautionsLine =
          verification.decoded_cautions.length > 0
            ? verification.decoded_cautions.join(", ")
            : "None";
        const text = [
          `## TandaHBS EIP-712 TrustAttestation Verification`,
          `- **Verdict:** ${verification.valid ? "VERIFIED AUTHENTIC" : verification.tampered ? "TAMPERED / DIGEST MISMATCH" : "INVALID"}`,
          `- **Subject:** \`${verification.subject || "unknown"}\` · **Standing:** ${verification.band_id || "--"} (${verification.score_100 ?? "--"}/100)`,
          `- **SHA-256 Digest Match:** \`${verification.digest_match}\` (\`${verification.expected_digest_sha256 || "--"}\`)`,
          `- **World Chain (480) Domain:** \`${verification.domain_ok}\` · **Oracle Seal:** \`${verification.seal_status}\` · **TTL:** ${verification.expired ? "Expired" : `${verification.remaining_ttl_sec}s remaining`}`,
          verification.v1_hard_verified !== null && verification.v1_hard_verified !== undefined
            ? `- **EIP-712 v1Hard Signature:** \`${verification.v1_hard_verified}\` · **Recovered Attester:** \`${verification.recovered_attester || "none"}\` (\`${verification.attester_tier || "unknown"}\`)`
            : null,
          `- **Decoded Active Chains:** ${chainsLine}`,
          `- **Decoded Cautions:** ${cautionsLine}`,
          verification.reasons.length > 0 ? `- **Failure Reasons:** ${verification.reasons.join(", ")}` : null,
        ]
          .filter(Boolean)
          .join("\n");
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text }],
              structuredContent: verification,
            },
          },
        };
      }

      if (toolName === "evaluate_erc8183_triad") {
        const triad = evaluateErc8183Triad(args);
        const dc = Number(triad.distinct_counts?.clusters || 0);
        const lambdaMin = dc >= 3 ? Number(Math.max(0.2, Math.min(1.0, dc / 3 * 0.25)).toFixed(4)) : 0.0;
        const text = [
          "## ERC-8183 Three-Seat Triad Evaluation",
          `* Verdict: ${triad.approved ? "APPROVED" : "VETOED (" + triad.veto_code + ")"}`,
          `* Independence: wallets=${triad.distinct_counts.wallets}, sponsors=${triad.distinct_counts.sponsor_commitments}, clusters=${triad.distinct_counts.clusters}`,
          `* Evaluator Floor: ${triad.evaluator_floor_bp} bp (minimum ${triad.min_evaluator_floor_bp} bp)`,
          `* Audience Binding: ${triad.audience_binding.verified ? "VERIFIED" : triad.audience_binding.code} (${triad.audience_binding.prefix})`,
          `* Bilateral Actuarial Margin: ${triad.actuarial_margin.bilateral_margin_micros} USDC micros`,
          triad.erc8183_settlement_proof
            ? `* ERC-8183 Attestation Hash (${triad.erc8183_settlement_proof.chain_id}): ${triad.erc8183_settlement_proof.attestation_hash} (${triad.erc8183_settlement_proof.settlement_action})`
            : null,
        ]
          .filter(Boolean)
          .join("\n");
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text }],
              structuredContent: {
                ...triad,
                algebraic_connectivity_lambda_min: lambdaMin,
                partnership_tiers: [ { tier: 1, name: "TandaBillV2_0bps_72h_Lockbox", contract: "0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a", fee_bps: 0, rescue_hours: 72 }, { tier: 2, name: "SafeWallet_TandaHBS_PolicyGuard", fee_bps: 0, min_clusters: 3 } ],
              },
            },
          },
        };
      }

      if (toolName === "tandahbs_evaluate_circle_readiness") {
        const requestedLang = ["en", "es", "pt", "id"].includes(String(args.lang || ""))
          ? String(args.lang)
          : null;
        const circleRaw = await evaluatePublicCircleRoster(
          {
            wallets: args.wallets,
            bill_total_usdc: args.bill_total_usdc ?? 100,
            ...(Array.isArray(args.seat_shares_usdc) ? { seat_shares_usdc: args.seat_shares_usdc } : {}),
          },
          {
            ...lookupDeps,
            source: "mcp",
          },
        );
        const sanitizedSeats = (circleRaw.seats || []).map((seat) => {
          const cleanHandle = seat.world_handle ? sanitizeMcpHandle(seat.world_handle) || null : null;
          const safeToken = cleanHandle || seat.address;
          const seatReportUrl = `https://fluxnimbusai.com/tandabill/trust/?q=${encodeURIComponent(safeToken)}${
            requestedLang ? `&lang=${requestedLang}` : ""
          }`;
          return {
            ...seat,
            query_token: sanitizeMcpHandle(seat.query_token) || seat.address,
            world_handle: cleanHandle,
            report_url: seatReportUrl,
            shareable_report_url: seatReportUrl,
            recommended_escrow_url: seat.veto_zero
              ? null
              : `https://app.tandabill.world/create?to=${encodeURIComponent(safeToken)}`,
          };
        });
        const seatTokens = sanitizedSeats.map((s) => s.world_handle || s.address);
        const walletsCsv = encodeURIComponent(seatTokens.join(","));
        const amtParam = encodeURIComponent(String(circleRaw.bill_total_usdc));
        const langSuffix = requestedLang ? `&lang=${requestedLang}` : "";
        const hasVetoedSeat = sanitizedSeats.some((s) => s.veto_zero === true);
        const counterpartyToken =
          sanitizedSeats.find((s) => s.address !== reqLower)?.world_handle ||
          sanitizedSeats.find((s) => s.address !== reqLower)?.address ||
          seatTokens[1] ||
          seatTokens[0] ||
          "";
        const exactFirstMilestone =
          circleRaw.milestone_tranches_usdc?.[0] ||
          Number(circleRaw.suggested_milestone_usdc || circleRaw.bill_total_usdc).toFixed(2);
        const cleanMilestoneAmt = String(exactFirstMilestone).replace(/\.00$/, "");
        const shareableCircleUrl = `https://fluxnimbusai.com/tandabill/trust/compare/?wallets=${walletsCsv}&amount=${amtParam}${langSuffix}`;
        const recommendedCircleEscrowUrl = hasVetoedSeat
          ? null
          : `https://app.tandabill.world/create?to=${walletsCsv}&amount=${encodeURIComponent(cleanMilestoneAmt)}`;
        const actionUrls = {
          public_circle_oracle: shareableCircleUrl,
          shareable_report_url: shareableCircleUrl,
          miniapp_circle_studio: `https://app.tandabill.world/trust?tab=circle&wallets=${walletsCsv}&amount=${amtParam}${langSuffix}`,
          miniapp_home_group_check: `https://app.tandabill.world/?to=${walletsCsv}#wallet-trust-showcase`,
          recommended_escrow_url: recommendedCircleEscrowUrl,
          create_milestone_split: hasVetoedSeat
            ? null
            : counterpartyToken
              ? `https://app.tandabill.world/create?amount=${encodeURIComponent(cleanMilestoneAmt)}&to=${encodeURIComponent(counterpartyToken)}`
              : "https://app.tandabill.world/create",
        };
const structuredContent = {
          ...circleRaw,
          ...(requestedLang ? { lang: requestedLang } : {}),
          recommended_escrow_url: recommendedCircleEscrowUrl,
          shareable_report_url: shareableCircleUrl,
          seats: sanitizedSeats,
          action_urls: actionUrls,
        };
        const sharesSummary = sanitizedSeats
          .map((s) => `$${s.seat_share_exact_usdc || Number(s.seat_share_usdc || 0).toFixed(2)}`)
          .join(" + ");
        const text = [
          `## TandaHBS Circle Readiness Oracle (${circleRaw.seat_count} Seats · $${circleRaw.bill_total_exact_usdc || circleRaw.bill_total_usdc.toFixed(2)} USDC)`,
          `- **Readiness Score:** ${circleRaw.readiness_score_100}/100 (\`${circleRaw.readiness_verdict}\`) · **Ceremony Tier:** \`${circleRaw.ceremony_tier}\``,
          `- **Effective Independent Seats:** ${circleRaw.effective_independent_seats} / ${circleRaw.seat_count} · **Weakest-Link Cap:** $${circleRaw.weakest_link_cap_usdc.toLocaleString("en-US")} USDC`,
          `- **Exact Atomic USDC Shares:** ${sharesSummary} = $${circleRaw.bill_total_exact_usdc || circleRaw.bill_total_usdc.toFixed(2)} (0¢ drift · peer balances exposed: \`false\`)`,
          `- **Milestone Split Plan:** ${circleRaw.suggested_milestone_count} x $${exactFirstMilestone} USDC ($0.00 / 0 bps protocol fee, 72h \`refundExpired()\`)`,
          `- **Circle Attestation Digest:** \`${circleRaw.attestation?.digest_sha256 || "--"}\``,
          `- **Public Web Circle Oracle:** ${actionUrls.public_circle_oracle}`,
          `- **Mini App /trust Studio:** ${actionUrls.miniapp_circle_studio}`,
        ].join("\n");
        return {
          isNotification: false,
          response: {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text }],
              structuredContent,
            },
          },
        };
      }
    } catch (err) {
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: err?.detail || err?.message || "TandaHBS lookup failed" }],
            structuredContent: {
              error: err?.message || "lookup_failed",
              status: err?.statusCode || 500,
              code: err?.code || null,
              ...(err?.tier ? { tier: err.tier } : {}),
              quota: err?.quota || null,
            },
          },
        },
      };
    }
  }

  if (method === "resources/list") {
    return {
      isNotification: false,
      response: {
        jsonrpc: "2.0",
        id,
        result: {
          resources: [
            {
              uri: "mcp://server-card.json",
              name: "TandaHBS MCP Server Card",
              mimeType: "application/json",
            },
            {
              uri: "tandahbs://governance/code-is-code.md",
              name: "Code is Code Autonomous AI & Contract Proof",
              mimeType: "text/markdown",
            },
            {
              uri: "tandahbs://river/utility-and-springs.md",
              name: "Crown TANDA River Utility & 3-Pool v5.4 (60/15/25 effective; 40/35/25 base) Reference",
              mimeType: "text/markdown",
            },
            {
              uri: "tandahbs://math/pot-poc-v54-vectors.json",
              name: "Canonical PoT x PoC v5.4 Cross-Repo Test Vectors (8 Links)",
              mimeType: "application/json",
            },
          ],
        },
      },
    };
  }

  if (method === "resources/read") {
    const uri = String(params.uri || "");
    if (uri === "mcp://server-card.json") {
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [{ uri, mimeType: "application/json", text: JSON.stringify(SERVER_CARD, null, 2) }],
          },
        },
      };
    }
    if (uri === "tandahbs://governance/code-is-code.md") {
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [{ uri, mimeType: "text/markdown", text: CODE_IS_CODE_MARKDOWN }],
          },
        },
      };
    }
    if (uri === "tandahbs://river/utility-and-springs.md") {
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [{ uri, mimeType: "text/markdown", text: RIVER_UTILITY_MARKDOWN }],
          },
        },
      };
    }
    if (uri === "tandahbs://math/pot-poc-v54-vectors.json") {
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [{ uri, mimeType: "application/json", text: POT_POC_V54_VECTORS_TEXT }],
          },
        },
      };
    }
    return {
      isNotification: false,
      response: { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown resource URI: ${uri}` } },
    };
  }

  if (method === "prompts/list") {
    return {
      isNotification: false,
      response: {
        jsonrpc: "2.0",
        id,
        result: {
          prompts: [
            {
              name: "check_counterparty_before_escrow",
              description:
                "Inspect a counterparty wallet or World @username across 6 EVM chains, summarize factual TandaHBS Trust Score + Fair Escrow Comfort caps, and verify Chain-480 contract safety.",
              arguments: [
                { name: "counterparty", description: "World @username or 0x address", required: true },
                { name: "amount_usdc", description: "Planned USDC split amount", required: false },
              ],
            },
            {
              name: "try_cyoa_quest_and_feedback",
              description:
                "Get the no-wallet 60s Interactive Split Walkthrough invite URL and CE Kaizen feedback instructions for human or AI testers.",
              arguments: [
                { name: "persona", description: "everyday | venture | agent", required: false },
              ],
            },
            {
              name: "plan_my_hbs_and_river_progression",
              description:
                "Build a personalized TandaHBS band and Crown TANDA River 3-Pool v5.4 (60/15/25 effective; 40/35/25 base) progression plan with What-If simulations and anti-wash guarantee.",
              arguments: [
                { name: "address", description: "Optional World @username or 0x wallet", required: false },
                {
                  name: "what_if",
                  description: "settle_diverse_circle | stewardship_72h_rescue | verify_world_id | wash_loop_10x",
                  required: false,
                },
              ],
            },
            {
              name: "audit_circle_and_verify_receipt",
              description:
                "Pre-check a 2-8 participant TandaBill circle roster for weakest-link PSTI comfort and seat independence, then verify its signed EIP-712 TrustAttestation receipts.",
              arguments: [
                {
                  name: "wallets",
                  description: "Comma-separated World @usernames or 0x addresses (2-8 seats)",
                  required: true,
                },
                {
                  name: "bill_total_usdc",
                  description: "Planned total bill amount in USDC",
                  required: false,
                },
              ],
            },
          ],
        },
      },
    };
  }

  if (method === "prompts/get") {
    const name = String(params.name || "");
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    if (name === "audit_circle_and_verify_receipt") {
      const rawRoster = String(args.wallets || "@samaltman, 0x2cf606f6ca5a5159816ac3c55eed64c672e54a1b");
      const safeSeats = rawRoster
        .split(/[\s,;]+/)
        .map((t) => (ADDRESS_RE.test(t) ? t.toLowerCase() : sanitizeMcpHandle(t)))
        .filter(Boolean)
        .slice(0, 8);
      const rosterList = safeSeats.length >= 2 ? safeSeats : ["@samaltman", "0x2cf606f6ca5a5159816ac3c55eed64c672e54a1b"];
      const parsedBill = Number(args.bill_total_usdc);
      const billAmt = Number.isFinite(parsedBill) && parsedBill > 0 ? parsedBill : 120;
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            description: "2-8 seat circle readiness & EIP-712 receipt audit briefing",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: `Call tandahbs_evaluate_circle_readiness with wallets=${JSON.stringify(rosterList)} and bill_total_usdc=${billAmt}, then verify one seat's signed receipt via tandahbs_verify_trust_attestation. Report the readiness verdict, weakest-link PSTI cap, effective independent seats, non-punitive milestone split plan ($0.00 protocol fee, 72h refundExpired()), and share both the public Circle Oracle link and Mini App /#wallet-trust-showcase deep link.`,
                },
              },
            ],
          },
        },
      };
    }
    if (name === "plan_my_hbs_and_river_progression") {
      const addressStr = typeof args.address === "string" && args.address.trim() ? sanitizeMcpHandle(args.address.trim()) : "";
      const whatIfStr = typeof args.what_if === "string" && args.what_if.trim() ? args.what_if.trim() : "settle_diverse_circle";
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            description: "Customer TandaHBS & Crown TANDA River progression briefing",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: `Call tandahbs_plan_standing_and_river_utility(${addressStr ? `address="${addressStr}", ` : ""}what_if="${whatIfStr}") and read tandahbs://river/utility-and-springs.md to explain fixed 33,000,000 Crown TANDA physics (98% River Vault / 2% 104-wk POL / 0% Founder, 208-week half-life utilization-gated emission (E_t = E_base * 2^(-t/208) * N_t/(N_t+5000)) + 20% R7 clearing sink, H_claim = 26 epochs (182d plus 90d recovery hold)), B1..B5 caps (0 TANDA required at USDC checkout, 480 TANDA B2..B5 Ascent milestones via mask 0x3C), and 0-gain anti-wash netting.`,
                },
              },
            ],
          },
        },
      };
    }
    if (name === "try_cyoa_quest_and_feedback") {
      const requestedPersona = ["everyday", "venture", "agent"].includes(String(args.persona || ""))
        ? String(args.persona)
        : "everyday";
      return {
        isNotification: false,
        response: {
          jsonrpc: "2.0",
          id,
          result: {
            description: "Friendly-tester 60s Interactive Split Walkthrough briefing",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: `Call tandabill_cyoa_quest_invite with persona="${requestedPersona}" and share the no-wallet quest URL plus the /api/ce-kaizen feedback format so a friendly human or agent tester can run through Screen 1-3 and leave UX feedback.`,
                },
              },
            ],
          },
        },
      };
    }
    if (name !== "check_counterparty_before_escrow") {
      return {
        isNotification: false,
        response: { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown prompt: ${name}` } },
      };
    }
    const target = sanitizeMcpHandle(String(args.counterparty || "@samaltman")) || "@samaltman";
    const parsedAmt = Number(args.amount_usdc);
    const amt = Number.isFinite(parsedAmt) && parsedAmt > 0 ? ` for a planned ${parsedAmt} USDC split` : "";
    return {
      isNotification: false,
      response: {
        jsonrpc: "2.0",
        id,
        result: {
          description: "Pre-escrow counterparty trust briefing",
          messages: [
            {
              role: "user",
              content: {
                type: "text",
                text: `Call tandahbs_check_wallet on ${target}${amt} (and tandabill_code_is_code_facts if helpful). Present only verified 6-chain facts, the TandaHBS Trust Score and Fair Escrow Comfort guideline, whether a fresh reset helps (it does not: B1 baseline), and share the Trust Score report link with me.`,
              },
            },
          ],
        },
      },
    };
  }

  return {
    isNotification: false,
    response: { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } },
  };
}

function toJsonRpcRateLimitError(rpcResp) {
  const sc = rpcResp?.result?.structuredContent || {};
  const msg =
    (Array.isArray(rpcResp?.result?.content) && rpcResp.result.content[0]?.text) ||
    "Rate limit exceeded: cso_model_extraction_shield";
  return {
    jsonrpc: "2.0",
    id: rpcResp?.id !== undefined ? rpcResp.id : null,
    error: {
      code: -32029,
      message: msg,
      data: {
        code: sc.code || "cso_model_extraction_shield",
        error: sc.error || "cso_model_extraction_shield",
        tier: sc.tier || "blocked",
        status: 429,
        ...(sc.quota ? { quota: sc.quota } : {}),
        x402_postage: { tier: "MICRO_POSTAGE", d_pot_d_postage: 0, usdc_to_torch0: 0 },
      },
    },
  };
}

export default async function handler(req, res, deps = {}) {
  setCorsHeaders(req, res);
  const method = String(req?.method || "GET").toUpperCase();

  if (method === "OPTIONS" || method === "DELETE") {
    res.status(204).end?.();
    return;
  }

  if (method === "GET") {
    const accept = String(req?.headers?.accept || "").toLowerCase();
    if (
      accept.includes("text/event-stream") &&
      !accept.includes("application/json") &&
      !accept.includes("text/markdown") &&
      !accept.includes("*/*")
    ) {
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.status(405).json({ error: "Stateless Streamable HTTP MCP endpoint; send JSON-RPC via POST /mcp" });
      return;
    }
    res.setHeader("Vary", "Accept");
    if (accept.includes("text/markdown")) {
      res.setHeader("Content-Type", "text/markdown; charset=utf-8");
      res.status(200).send(CODE_IS_CODE_MARKDOWN);
      return;
    }
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(200).json(SERVER_CARD);
    return;
  }

  if (method !== "POST") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "Method not allowed; use POST /mcp for JSON-RPC or GET /mcp for discovery" });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    if (err?.statusCode === 413) {
      res.status(413).json({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Payload exceeds 32 KB safety ceiling" },
      });
      return;
    }
    res.status(400).json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
    return;
  }

  const ctx = {
    ipKey: extractIpKey(req),
    isAuthenticated: hasValidInternalApiKey(req),
    protocolHeader: req?.headers?.["mcp-protocol-version"],
    fetch: deps.fetch,
    useCache: deps.useCache,
    req,
    rawBody: typeof req?.rawBody === "string" ? req.rawBody : JSON.stringify(body),
    postagePublicKey: deps?.postagePublicKey || process.env.TANDAHBS_POSTAGE_ED25519_PUBKEY || null,
    challengeSha256: deps?.challengeSha256,
    nowSec: deps?.nowSec,
  };

  if (Array.isArray(body)) {
    if (body.length === 0) {
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.status(400).json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Empty batch" } });
      return;
    }
    const toolsCallCount = body.filter(
      (item) => item && typeof item === "object" && item.method === "tools/call",
    ).length;
    if (toolsCallCount > MAX_MCP_TOOL_BATCH || body.length > 8) {
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.status(400).json({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message: `Batch limit exceeded: max ${MAX_MCP_TOOL_BATCH} tools/call items (8 total messages) per request`,
        },
      });
      return;
    }
    const outcomes = await Promise.all(body.map((item) => handleMcpRpc(item, ctx)));
    const replies = outcomes.filter((o) => !o.isNotification && o.response).map((o) => o.response);
    if (replies.length === 0) {
      res.status(202).end?.();
      return;
    }
    const shieldBlocked = replies.some(
      (r) => r?.result?.structuredContent?.code === "cso_model_extraction_shield",
    );
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    if (shieldBlocked) {
      const mapped = replies.map((r) =>
        r?.result?.structuredContent?.code === "cso_model_extraction_shield"
          ? toJsonRpcRateLimitError(r)
          : r,
      );
      res.status(429).json(mapped);
      return;
    }
    res.status(200).json(replies);
    return;
  }

  const outcome = await handleMcpRpc(body, ctx);
  res.setHeader("Mcp-Method", Array.isArray(body) ? "batch" : String(body?.method || "unknown"));
  if (body?.method === "tools/call" && body?.params?.name) {
    res.setHeader("Mcp-Name", String(body.params.name));
  }
  res.setHeader("Access-Control-Expose-Headers", outcome.httpStatus === 402 ? "PAYMENT-REQUIRED, X-TandaHBS-Challenge, Mcp-Method, Mcp-Name" : "X-TandaHBS-Challenge, Mcp-Method, Mcp-Name");
  if (outcome.isNotification) {
    res.status(202).end?.();
    return;
  }
  const blockedCode = outcome.response?.result?.structuredContent?.code;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  if (blockedCode === "cso_model_extraction_shield") {
    res.status(429).json(toJsonRpcRateLimitError(outcome.response));
    return;
  }
  if (body && typeof body === "object" && body.method === "tools/call" && ["tandahbs_check_wallet", "assess_counterparty", "tandahbs_assess_counterparty"].includes(body.params?.name)) {
    const sc = outcome.response?.result?.structuredContent;
    if (sc && sc.address && !outcome.response?.result?.isError) {
      const bp = Number.isInteger(sc.verified_floor_bp) ? sc.verified_floor_bp : Math.round(Number(sc.trust_score?.score_100 || 0) * 100);
      applyNodeFloorContract(res, { status: 200, address: sc.address, floor: (bp / 100).toFixed(2), basis: sc.degraded ? "unavailable" : "multichain_rpc_v54", band: sc.preview_band || sc.band?.id || "B1", role: "WALLET_SUBJECT", degraded: Boolean(sc.degraded), quarantined: Boolean(sc.quarantined) });
    }
  }
  // Apply any outcome.headers onto res
  if (outcome.headers && typeof outcome.headers === "object") {
    for (const [key, value] of Object.entries(outcome.headers)) {
      res.setHeader(key, value);
    }
  }

  // Wave R41: emit the X-TandaHBS-Challenge header on auth, payment, quarantine, and tool-error outcomes
  const _challengeStatus = Number(outcome.httpStatus || 200);
  if ([401, 402, 403].includes(_challengeStatus) || Boolean(outcome.response?.result?.isError)) {
    res.setHeader(X_TANDAHBS_CHALLENGE_HEADER, buildTandaHbsChallengeHeader({ reason_code: outcome.response?.result?.structuredContent?.code || outcome.response?.error?.code || "AUTH_REQUIRED" }));
  }

  res.status(outcome.httpStatus || 200).json(outcome.response);
}
