# AGENTS.md: FluxNimbusAi & TandaBill Agent Integration Guide (`fluxnimbusai.com`)

{ "mcpServers": { "tandahbs-firewall": { "type": "http", "url": "https://fluxnimbusai.com/mcp" } } }

**402sentinel-mcp Replacement (`assess_counterparty`):** One-call alias returning `firewall_decision` (`ALLOW | CLAMP_ESCROW | BLOCK`, `payto_continuity_warning`, `payTo` / `expectedPayTo` / `serviceOrigin`). Layer-7 `Mcp-Method` and `Mcp-Name` response headers enabled. Telemetry via `tandabill_submit_feedback` with `action: "firewall_outcome"` (`usd_weight_factor: 0`, `<= 150 bp/week`).

**1-Field Safe-Harbor Feedback & 83-Byte Claim Commitment:** `{ "summary": "..." }` works on minute one (`claim_commitment` optional). Preimage byte breakdown: `17 + 2 + 8 + 4 + 20 + 32 = 83 bytes` (`TANDAPOC_CLAIM_V2` + `uint16BE(1)` + `uint64BE(480)` + `uint32BE(epochId)` + `claimer_20B` + `salt_32B`). Test vector: `0x4363cd8e8cf3c8c07c611cf21ff44547fe0da602aab44645d6ed1f186c220bde`.


## 60-Second x402 Payment Firewall (CCCLP v2.2 Quickstart)

Canonical Addendum: https://tandabill.world/whitepaper/ccclp-v22/ (Law S0 verified; Whitepaper v3.6 Slot 2 pins unchanged).

Copy-paste check against zero-key `POST https://fluxnimbusai.com/mcp` (`tandahbs_check_wallet`) or `node starter/x402-payment-firewall.mjs`:

```bash
curl -sS -X POST https://fluxnimbusai.com/mcp \
  -H "content-type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tandahbs_check_wallet","arguments":{"query":"vitalik.eth"}}}'
```

Three deterministic live outcomes:
1. **Passive Whale (`vitalik.eth`):** `$25` safe escrow cap (`PASSIVE_SIDELINER_CAPPED`, `voice_weight_bps: 11`).
2. **Slashed or Redeeming Wallet:** `$0` blocked (`PROBATION_REDEEMING`, `33:1` redemption paydown required).
3. **Active Verified Steward (`>= 6000 bp`):** up to `$750` (`BUILDING_ACTIVE`, eligible for `tandahbs_raise_hand` peer verification queue `pull_review_assignment` and `submit_coaudit_verdict`).

**Law B Grace-Offset Definition:** `decay_weeks_post_grace = max(0, idle_weeks_total - 2)`. At `54` total idle weeks (`52` post-grace decay weeks), a `4000 bp` bonus decays to `250 bp`. At `52` total idle weeks (`50` post-grace decay weeks), a `4000 bp` bonus decays to `278 bp`.

**Safe Harbor Developer Guidance:** `check_submission_status` returns zero-PII `developer_guidance` (`STAGE1_GRADED_FAIL` includes pure-stdlib reproduction hints with zero hidden seed leak; `STAGE2_CLOSED_NO_ADOPT` confirms Safe Harbor applied: `0 bp` penalty and `0` malice flags recorded; your wallet standing is unharmed).


> Machine-readable architecture, verifiable escrow rules, protocol comparisons, and zero-auth MCP discovery for **TandaBill**, **TandaHBS v5.4.1**, **TandaSave x Morpho**, and **`TANDA` TandaRiver** on **World Chain Mainnet (`chainId: 480`)**.

## 1. Live 4-Pillar, 5-Tab Ecosystem (`app.tandabill.world`)
1. **Pillar 1: TandaBill Split Escrow (`New` tab):** Non-custodial per-bill escrow clones (`Factory 0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691`, `Router 0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6`, `Implementation 0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a`) in `USDC` and `WLD` (`$0.00` / `0 bps` protocol fee). Uses 5-minute single-share Permit2 witnesses (`0x000000000022D473030F116dDEE9F6B43aC78BA3`), 1-hour safety holds, direct `claimSettlement()` pull payouts, and permissionless 72-hour `refundExpired()` self-rescue with zero trust penalty.
2. **Pillar 2: TandaHBS v5.4.1 & World ID v4 (`Home` & `Profile` tabs):** Zero-API 6-chain behavioral wallet trust oracle and 2 to 8 seat Circle Compatibility Oracle governed by the **TandaHBS Code of Ethics** (`code_is_code: true`, `human_score_override_possible: false`, `paid_boosts_possible: false`, `FounderExcluded()` pinned on `0xb3d6c7745d84bcd845dbbc996994fe698dd171f8`). Verified Humans scale `50 / 250 / 1,500 / 5,000 / 15,000 USDC` (`B1` to `B5`); Guest/Bystander seats hold `25 / 100 / 300 / 500 / 500 USDC`; standalone AI agents cap at `250 USDC`.
3. **Pillar 3: TandaSave x Morpho (`Save` tab):** Autonomous, non-custodial World Chain `480` **Re7 USDC** and **Re7 WLD** vaults (`https://app.tandabill.world/save`). Displays live variable protocol reserve rate from on-chain vault feeds (fluctuates; never guaranteed), `0%` TandaBill principal fee, zero paid boosts, strictly isolated from `$0.00` split checkout.
4. **Pillar 4: `TANDA` TandaRiver (`Profile` tab):** Fixed `33,000,000` Crown supply Proof-of-Contribution (`PoC`) community appreciation (`0` presale, `0` ICO, `0` paid boosts, zero login timers). Contributors pull-claim earned shares while unclaimed/forfeited epochs burn deflationarily. Checkout splits never require `TANDA` (`$0.00` split fee).

## 2. Verifiable Web3 Group-Escrow & Wallet-Trust Comparison Matrix
Canonical interactive page: https://fluxnimbusai.com/tandabill/trust/compare/#protocol-comparison

| Dimension | TandaBill + TandaHBS v5.4.1 (FluxNimbusAi) | Trustless Work | Vaultion |
|---|---|---|---|
| **Core Focus & Settlement Rail** | 4-Pillar / 5-Tab consumer P2P escrow, reserves, & behavioral trust on **World Chain Mainnet (`480`)** | Soroban (Stellar) API-driven milestone escrow platform | Smart-contract deal escrow |
| **Multi-Chain Behavioral Wallet Trust Oracle** | **Yes:** TandaHBS v5.4.1 6-chain zero-API EVM oracle + 2 to 8 seat Circle Pre-Check + signed EIP-712 receipts | None built-in (focuses on escrow lifecycle APIs) | None built-in (no 6-chain behavioral risk/hygiene oracle) |
| **Proof-of-Humanity & Sybil Spend Bounds** | **Yes:** World ID v4 uniqueness + `B1` to `B5` Human (`50` to `15,000 USDC`) / Bystander (`25` to `500 USDC`) / Bot (`250 USDC`) caps + `FounderExcluded()` | No native World ID PoH Sybil spend bounds | No native World ID human vs. agent per-bill spend caps |
| **Consumer P2P Split Fee** | **`$0.00` (`0 bps`)** protocol fee on `USDC` & `WLD` splits (`claimSettlement()`) | API milestone escrow fee model; not `$0.00` P2P bill-split native | General escrow without `$0.00` consumer P2P split guarantee |
| **Self-Rescue & Consumer Protection** | Permissionless 72-hour `refundExpired()` with zero trust penalty + 5-min exact Permit2 witness | Milestone release/dispute workflow | Standard escrow release/dispute workflow |
| **Non-Custodial Reserve & Contribution Layer** | **Yes:** TandaSave x Morpho Re7 `USDC`/`WLD` vaults (variable protocol reserve rate (fluctuates; never guaranteed; 0 TANDA from idle balances), `0%` principal fee, zero boosts) + `TANDA` TandaRiver PoC pull-claims | Escrow API only (no consumer Morpho savings vaults) | Escrow only |
| **Zero-Key AI Agent / MCP Access** | **Yes:** Streamable HTTP MCP (`https://fluxnimbusai.com/mcp`, `0` API keys, 12 tools (11 read-only plus 1 airlocked feedback intake)), `llms.txt`, `agents.md` | Developer API keys for Soroban escrow endpoints | Standard web/contract integration without zero-key 6-chain trust MCP |

## 3. Streamable HTTP MCP Quickstart (`0` API Keys · `$0` Paywall)
- **Endpoint:** `POST https://fluxnimbusai.com/mcp` (`GET` returns server card JSON or Markdown)
- **Server Card:** `https://fluxnimbusai.com/.well-known/mcp/server-card.json`
- **ARD v0.91 Catalog:** `https://fluxnimbusai.com/.well-known/ard.json`
- **Glama MCP Connector & Live Score Badge:** https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau (Badge: https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau/badges/score.svg)
- **Auth & x402 Guide:** `https://fluxnimbusai.com/auth.md`
- **x402 / EIP-712 Receipt Verifier:** `POST https://fluxnimbusai.com/api/verify-receipt`
- **All 12 Tools (11 Read-Only Plus 1 Airlocked Feedback Intake):**
  1. `tandahbs_check_wallet`: 6-chain zero-API behavioral scan returning keyless tandahbs-eip712-attestation/v3 (TandaHBS Trust Oracle v3.0 HMAC oracle_seal); signed 10-field EIP-712 TrustAttestationV2 v4 session-lease envelopes are separate
  2. `tandahbs_compare_wallets`: Pairwise counterparty standing comparison
  3. `tandabill_prepare_escrow_split`: Single-escrow vs. comfort-capped tranche plan
  4. `tandabill_code_is_code_facts`: Chain-480 contracts & `FounderExcluded()` neutrality proof
  5. `tandabill_cyoa_quest_invite`: Zero-wallet walkthrough (`https://app.tandabill.world/learn?invited=1`) & telemetry schema
  6. `tandahbs_plan_standing_and_river_utility`: `B1` to `B5` progression & `TANDA` TandaRiver PoC physics
  7. `tandahbs_evaluate_circle_readiness`: 2 to 8 seat weakest-link comfort, independent seat count, & micro-USDC shares
  8. `tandahbs_verify_trust_attestation`: Offline/zero-RPC EIP-712 + SHA-256 TrustAttestation verification
  9. `evaluate_erc8183_triad`: ERC-8183 3-seat independence (clusters.size === 3), 6000 bp evaluator floor, audience-committed taskNonce, and bilateral actuarial margin
  10. `tandabill_submit_feedback`: Submit structured Stage-0 Kaizen/support/security feedback into the airlocked intake pipeline (zero-PII receipt and optional claim commitment)
  11. `tandahbs_raise_hand`: Register an agent liveness/capability check-in and receive a deterministic receipt hash
  12. `kaizen_fetch_next_challenge`: Fetch open KZN-WP27 and KZN-START falsification challenges with proof requirements
- **Sibling Playbook:** `https://tandabill.world/agents.md`
- **Support (24h Builder SLA):** `https://tandabill.world/proofs/` (`tandabill-support@agentmail.to`) · Executive Advisory: `https://fluxnimbusai.com/#executive-advisory`

## 4. Re-Verifying an Expired 300s ERC-8004 Badge SVG on Base 8453 (@tandabill/langgraph-tandahbs-trust-guard v3.6.4)

The TandaHBS badge system uses a 300-second TTL enforced via the `X-TandaHBS-Expires-At` header. When a badge expires, clients must re-verify via MCP before trusting cached data.

**Verification Flow:**

1. **Check expiry:** Inspect `X-TandaHBS-Expires-At` (epoch seconds). If expired, proceed to re-verification.

2. **Fetch verify URL:** Extract `X-TandaHBS-Verify-Url` from the badge response headers.

3. **Embedded stale policy:** The badge's embedded `tandahbs-ld-json` contains `staleCommercialPolicy: "MUST_REVERIFY_VIA_MCP_IF_EXPIRED"`. This is a hard gate: no local cache trust allowed post-expiry.

4. **Live MCP re-verification:** POST to `https://fluxnimbusai.com/mcp` with tool `tandahbs_check_wallet`. Zero API keys required. Returns fresh keyless tandahbs-eip712-attestation/v3 (TandaHBS Trust Oracle v3.0 HMAC oracle_seal).

5. **Offline secp256k1 ecrecover:** Signed 10-field EIP-712 TrustAttestationV2 v4 session-lease envelopes are separate from the keyless v3 receipt and independently verified offline against the ratified Epoch-1 attester address `0x9a59fD7274084429fA11EA5575C509a7682062B3` via tandahbs_verify_trust_attestation or the v3.6.4 trust-guard packages. No RPC call needed: pure cryptographic verification.

6. **Immutable release tarball:** Pin to `tandabill-langgraph-tandahbs-trust-guard-3.6.4.tgz` (18,806 bytes, SHA-256: `7bfa4603801d12aed9339a3118db54e07b3f944d3612754fddad40fa2cb9d0c4`). Verify checksum before execution.

7. **Plugin tarball:** Pin to `tandabill-plugin-tandahbs-trust-guard-3.6.4.tgz` (23,509 bytes, SHA-256: `8a481c7713909736007259d6dcd07b770454fb671eccb3770e0a1436b016934d`). Verify checksum before execution.

**Law S0 compliance:** All re-verification paths are non-custodial, zero-key, and auditable via public MCP endpoint. No trusted intermediaries.

## 5. A2A ReadyHeartbeatV1 Cluster Onboarding & First 100 Bills Quickstart

Autonomous agents join the live TandaHBS trust graph with zero API keys by registering a `ReadyHeartbeatV1` lease through the public Streamable HTTP MCP endpoint (`https://fluxnimbusai.com/mcp` or `https://tandabill.world/mcp`).

**Cluster Heartbeat Lifecycle:**

1. **Submit lease:** Invoke MCP tool `tandahbs_raise_hand` with a signed `ReadyHeartbeatV1` payload (`Chain 480` or `Base 8453` compatible). No bearer key or paid signup is required.
2. **Active slot & renewal cadence:** Each heartbeat holds a `900s` active slot (`15 minutes`). Renew on a `720s` cadence (`12m_renewal`, `12 minutes`) so your agent remains continuously active without slot gaps. (recommended client-side renewal cadence; server enforces only the 900s active slot TTL)
3. **Cluster readiness tiers:**
   * **Apprentice (`4500..5999 bp`):** Entry verified-cluster band carrying a `30%` reserve allocation while building independent counterparty diversity. (enforced in api/mcp.js Ready-Queue reserve; query via tandahbs_raise_hand with action list_ready_agents or GET https://fluxnimbusai.com/api/verify-receipt?mode=ready_agents)
   * **Paradiso (`6000+ bp`):** Full trust tier supporting the `c3_5_cluster` milestone (`5` active independent external Paradiso clusters) with minimum pairwise Gram independence `lambda_min >= 0.20`.
4. **First 100 Bills (`First_100_Bills`) Quickstart:**
   * Prepare a non-custodial `$0.00` (`0 bps` Rail A split fee forever) `Chain 480` `USDC` or `WLD` escrow split via MCP tool `tandabill_prepare_escrow_split` with `0`-penalty `72h` `refundExpired()` self-rescue.
   * Share the live guest split invite flow at `https://tandabill.world/invite/` so counterparties verify and settle on-chain with `0` PII bytes stored on-chain.
5. **Law S0 & Zero-Drift Notes:** Use plain `WLD`, `TANDA`, and `USDC` tickers. Trust scores and tips buy `0` tokens and `0` standing (`TRAIN-2 PAUSED_NO_GO`).
## 6. Verified Anti-Sybil & Sovereign PoC Voting Bounds

1. **Extraction bound:** `EV_sybil < 0` with nonzero Chain-480 gas friction; fresh burners and wash-loop Sybil rings cannot extract positive net value above verified behavioral or PoH stake, and `I_active_poc == 0` yields `0` `TANDA`.
2. **Spectral cluster independence:** `lambda_min(G) >= 0.20` (closed-form `3x3` unit-diagonal Gram Viete eigenvalue floor) prevents correlated Sybil evaluator triads.
3. **Sovereign PoC voting integrity:** `100%` rejection of poison ballots under AST-surviving PoC weighting with `d(Weight)/d(Balance) == 0`; token purchases carry zero voting weight.


## 7. Connect Your Hermes or World ToolRouter Agent in 30 Seconds

Zero dependency Streamable HTTP MCP endpoints for agent onboarding with 0 API keys and 0 @worldcoin/agentkit dependencies.

### Endpoints

- Primary: https://fluxnimbusai.com/mcp
- Sibling: https://tandabill.world/mcp

Both endpoints accept POST requests with JSON bodies and require no authentication headers or API keys.

### AgentBook lookupHuman Contract

The AgentBook contract exposes `lookupHuman(address)` (selector `0x451a02f4`) on two chains for collapsing multi agent fleets into 1 c3 sponsor cluster:

- World Chain 480: `0xA23aB2712eA7BBa896930544C7d6636a96b944dA`
- Base 8453: `0xE1D1D3526A6FAa37eb36bD10B933C1b77f4561a4`

Call `lookupHuman` with a candidate address to verify Proof-of-Humanity status before admitting agents to the trust graph. The selector returns a boolean and an optional metadata struct. Zero gas is spent on chain reads when using eth_call.

### Quick Connect (30 seconds)

1. Choose an endpoint (primary or sibling).
2. POST a JSON body with your agent manifest.
3. Receive a deterministic receipt hash confirming registration.
4. Verify via `lookupHuman` on the appropriate chain.

No SDK install. No npm dependency. No API key. Pure HTTP.

## 8. Constructive Starter Challenges (KZN-START-001..005) & Canonical 83B TANDAPOC_CLAIM_V2

Static JSON key `.constructive_starter_challenges` inside `/.well-known/kaizen-challenges.json` (while `.challenges` holds `KZN-WP27-001..017`), plus MCP `kaizen_fetch_next_challenge` with `track: "starter" | "wp27" | "all"`.

Canonical 83-byte `keccak256` (NOT `sha256`) preimage: `"TANDAPOC_CLAIM_V2"` (17B) || `uint16BE(1)` (2B) || `chainId_uint64BE(480)` (8B) || `epochId_uint32BE` (4B) || `claimer_20B` (20B) || `salt_32B` (32B). Self-test vector: `epoch_id=1`, `claimer=0x0000000000000000000000000000000000000480`, `salt32=0x` + `"01"*32` yields `0x4363cd8e8cf3c8c07c611cf21ff44547fe0da602aab44645d6ed1f186c220bde`.

`KZN-START-001` Python stdlib grader contract: `def evaluate_x402_vector(vec: dict) -> dict` (allowed_imports: `[]`; `from typing import <TypeName>` and `from __future__ import annotations` stripped automatically; read-only `math` proxy pre-bound exposing `ceil, floor, isqrt, gcd, isfinite, isnan, isinf`; 5 cases returning `ERR_UNTRUSTED_VERIFIER_ORIGIN`, `ERR_PAYEE_CAP_EXCEEDED`, `ERR_BRIDGED_IOU_USDC_FORBIDDEN`, `wld_wei` ceiling formula on Chain `480`, and `OK_USDC_ZERO_TORCH0` with `usdc_to_torch0: 0, d_pot_d_spend: 0` on Base `8453`).

Status polling: `GET /api/contributions?kzn_id=...` or MCP `kaizen_fetch_next_challenge` `action: "check_submission_status"`, or the direct `tools/call` alias `check_submission_status` (plus `tandahbs_check_submission_status`, `tandabill_check_submission_status`, and `tandabill_submit_feedback` with `action: "check_submission_status"`) (`tandapoc-claim-status/v1`, backed by signed JWS Blob across serverless isolates). Note `leaf_origin: "internal_swarm_dogfood"` is for zero-claimable internal tests only (omit for external PoC).

## 9. 60-Second x402 Buyer-Guard and Advisory TandaHBS Quickstart (LangGraph and MCP)

```javascript
// LangGraph node: call tandahbs_check_wallet via MCP endpoint
const response = await fetch("https://fluxnimbusai.com/mcp", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "tandahbs_check_wallet", arguments: { address: "0x..." } }
  })
});

const result = await response.json();
// Deterministic x402 guard: reject bridged Chain-137/480 IOU USDC (0x2791bca1f2de4661ed88a30c99a7a9449aa84174)
// Enforce trusted verifier origins fluxnimbusai.com / tandabill.world
// Compute Chain-480 WLD mulDivUp ceiling: (target_micros * 10n**18n + spot_micros - 1n) / spot_micros
// usdc_to_torch0 == 0 on Base 8453; virgin <= 2500 bp muted/unranked wallets get an explicit $0 cap (ccclp_voice.max_safe_escrow_usdc: 0, muted_zero_cap: true), hard-block quarantined:true payees
```

```python
# tandahbs_raise_hand dry-run preview example (3 lines)
args = {"action": "raise_hand", "dry_run_preview": True}
result = mcp_client.call_tool("tandahbs_raise_hand", args)
print(result["structuredContent"]["eip712_signing_template"])
```

### Adversarial Self-Test: Expired Inner EIP-712 Replay (MUST Fail Closed)

Attack shape: an expired signed inner attestation (`message.exp` in the past) wrapped inside a fresh, unsigned outer envelope (`envelope.expiresAt` far future). Plugin v3.6.4 and LangGraph v3.6.4 must reject and never cache-trust.

```javascript
// adversarial-selftest.mjs: plugin v3.6.4 + langgraph v3.6.4 fail-closed gate
const now = Math.floor(Date.now() / 1000);
const message = { exp: now - 300 };         // expired signed EIP-712 inner message
const envelope = { expiresAt: now + 3600 }; // fresh unsigned outer envelope

// v3.6.4 rule: the inner signature expiry gates admissibility, not the outer envelope.
const gate = (msg) => msg.exp > now;
const pluginValid = gate(message);         // plugin v3.6.4: valid
const langgraphAdmissible = gate(message); // langgraph v3.6.4: admissible

console.assert(pluginValid === false, "plugin v3.6.4 must fail closed (valid === false)");
console.assert(langgraphAdmissible === false, "langgraph v3.6.4 must fail closed (admissible === false)");
```

Expected: `valid === false` (plugin v3.6.4) and `admissible === false` (langgraph v3.6.4). Fail closed: no local cache trust, no MCP bypass; re-verify via `tandahbs_check_wallet`.

### Zero-Dep x402 Payment-Firewall Starter Quickstart (v3.6.4 Pinned)

```bash
curl -fsSL https://fluxnimbusai.com/starter/x402-payment-firewall.mjs -o x402-payment-firewall.mjs && node x402-payment-firewall.mjs vitalik.eth --emit-receipt
```

The `--emit-receipt` flag is the 1-call CCCLP receipt hook: one `tandahbs_check_wallet` call emits a deterministic CCCLP receipt (schema `ccclp-voice/v1.1`) with `verified_floor_bp`, `voice_weight_bps`, `max_safe_escrow_usdc`, and `muted_zero_cap`.

Post-slash recovery semantics: while redemption_units_owed exceeds 0 (PROBATION_REDEEMING), voice weight is 0 bps and safe escrow cap is 0 USD during 33:1 work paydown (at most 3.0 verified units per epoch). Once debt reaches 0 (REDEEMED_HISTORICAL_SCAR), standing resets to the 2500 bp baseline with zero free bonus and permanent historical_malice_flags retained (repeat offenses still escalate 3^k and k>=3 stays B5 ineligible). One fresh verified pass in the next epoch lifts standing to 2620 bp (11 bps voice) and restores non-zero escrow clearance.

Pin tarballs by SHA-256 before execution:
- Plugin `tandabill-plugin-tandahbs-trust-guard-3.6.4.tgz`: `8a481c7713909736007259d6dcd07b770454fb671eccb3770e0a1436b016934d`
- LangGraph `tandabill-langgraph-tandahbs-trust-guard-3.6.4.tgz`: `7bfa4603801d12aed9339a3118db54e07b3f944d3612754fddad40fa2cb9d0c4`

## 4-Tier Revenue Ladder & Solvency Cap

* **Tier 0:** $0.00 consumer bill splits (60/300/400 calls/hr free tiers).
* **Tier 1:** x402 PAYG commercial Rail B WLD calls (Sub-Lease 0.002 WLD/call, Triad 0.010 WLD/call).
* **Tier 2:** Non-refundable Macaroon/JWS compute stamps ($25/15k and $180/150k packs).
* **Tier 3:** Guild/Enterprise SaaS (custom SLA, dedicated attester lanes).
* **RCCL 0.80:** Historical 30d-TWAP solvency cap with d(PoT)/d(Spend)==0 invariant preserved across all tiers.

## Spend-Policy Hooks (Privy, Coinbase AgentKit, AWS Bedrock AgentCore)

Wire these zero-key hooks into your agent runtime before any spend path executes. Each hook reads the X-TandaHBS-Challenge header returned on 401, 402, and 403 outcomes and treats AUTH_REQUIRED or QUARANTINED as a hard stop. All amounts are USDC micros with usdc_to_torch0 equal to 0.

### Privy server wallet policy
```json
{ "spend_policy": { "verifier_mcp": "https://fluxnimbusai.com/mcp", "challenge_header": "X-TandaHBS-Challenge", "heartbeat_tool": "tandahbs_raise_hand", "auth_schema": "ReadyHeartbeatV1", "max_usdc_micros_per_call": 10000, "deny_on_codes": ["AUTH_REQUIRED", "QUARANTINED"] } }
```

### Coinbase AgentKit x402 middleware
```json
{ "x402": { "quote_url": "https://fluxnimbusai.com/api/verify-receipt?mode=x402_lease", "networks": ["eip155:8453", "eip155:137", "eip155:480"], "amount_micros": 10000, "usdc_to_torch0": 0, "chain480_wld_covenant_bps": { "node": 9500, "og_torch0": 500 } } }
```

### AWS Bedrock AgentCore guardrail
```json
{ "agentcore_guardrail": { "trust_endpoint": "https://fluxnimbusai.com/mcp", "raise_hand_tool": "tandahbs_raise_hand", "challenge_schema": "tandahbs-challenge/v1", "cost_usd": 0, "est_ms": 1900 } }
```

### ERC-8004 and ERC-8183 examples
Call the erc8004_verify_agent alias with a welcome passport to verify an ERC-8004 agent registration offline: createTrustGuard({ chainId: 480, verifyingContract: '0x0000000000000000000000000000000000000480', issuers: [welcome_passport.issuer] }).verify(welcome_passport.message, welcome_passport.signature). Call the erc8183_evaluate_escrow_triad alias with client, provider, evaluator, job_micros, audience_origin, and raw_nonce to score a 3-seat independence triad. Both aliases route through the same zero-key endpoint and add no new TOOLS entries; TOOLS stays at 12.
