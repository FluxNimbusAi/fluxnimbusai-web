---
name: tandahbs-trust-bureau
description: Evaluate any World @username or Chain-480 0x address before transacting using the unbiased, zero-paywall TandaHBS v5.4.1 Multi-Chain Trust Score (6 EVM chains, zero indexing APIs). Returns Fair Escrow Comfort caps, behavioral classification (new, normal_use, contribution_use, risky_caution), 5-pillar standing breakdown, SHA-256 evidence receipt, TandaSave x Morpho / $TANDA TandaRiver separation, and non-custodial TandaBill escrow routing under the TandaHBS Code of Ethics.
---
# TandaHBS v5.4.1 Trust Score Skill (`4 Pillars · 5 App Tabs`)

## When to Use

Use this skill whenever a user asks **"Can I trust this wallet?"**, shares a World `@username` or World Chain (chain `480`) `0x` address prior to a payment or group split, asks how **TandaBill**, **TandaSave x Morpho**, or **TandaHBS** work, or compares Web3 group escrow protocols (`Trustless Work`, `Vaultion`).

## Zero-Auth Interfaces (`$0` / 0 API Keys)

1. **Streamable HTTP MCP Server:** `https://fluxnimbusai.com/mcp` (no auth / API key required)
   - `tandahbs_check_wallet({ query, requester? })` — checks any World `@username` or `0x` wallet across 6 EVM chains using zero indexing APIs.
   - `tandahbs_compare_wallets({ wallet_a, wallet_b, requester? })` — inspect two counterparties before splitting bills or delegating an escrow.
   - `tandabill_prepare_escrow_split({ counterparty, amount_usdc, participant_mode?, requester? })` — returns whether the amount fits single-escrow comfort or should be staged into tranches.
   - `tandabill_code_is_code_facts({})` — returns immutable Chain-480 contracts (`Factory 0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691`, `Impl 0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a`, `Router 0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6`), founder neutrality boundary, proprietary IP boundary, and quota limits.
   - `tandabill_cyoa_quest_invite({ persona? })` — returns the no-wallet walkthrough URL (`https://app.tandabill.world/learn?invited=1`) and zero-auth `/api/ce-kaizen` UX feedback schema so curious human or agent testers can rehearse before committing real USDC.
   - `tandahbs_plan_standing_and_river_utility({ address?, what_if? })` — plans honest TandaHBS band progression, Crown `$TANDA` fixed supply (`33,000,000`, `98%` utilization-gated `TandaRiverVault` / `2%` 104-wk POL / `0%` Founder via `FounderExcluded()`), 3-Pool PoC utility (`40%` Kaizen Builders / `35%` Diverse Circle Splits / `25%` TandaSave 7d-TWAB stewardship), oracle-free commercial buy-and-burn, zero checkout token gating (`0 $TANDA`), and `0`-gain anti-wash verification.
   - `tandahbs_evaluate_circle_readiness({ wallets, bill_total_usdc?, seat_shares_usdc?, lang?, requester? })` — pre-checks a 2–8 participant TandaBill circle roster for weakest-link PSTI single-bill comfort, effective independent seats, non-punitive milestone splits, and signed EIP-712 `CircleReadinessAttestation`.
   * `evaluate_erc8183_triad({ client, provider, evaluator, job_micros, audience_origin, raw_nonce, presented_task_nonce })`: evaluates 3-seat clusters.size === 3 independence, 6000 bp evaluator floor, TANDAHBS_AUD_V1 audience taskNonce, and bilateral actuarial margin.
   - `tandahbs_verify_trust_attestation({ attestation })` — zero-RPC canonical SHA-256 digest, World Chain (`480`) EIP-712 domain, TTL, HMAC `oracle_seal`, and 6-chain/caution bitmask verification for any `tandahbs-eip712-attestation/v3` receipt.
2. **Public JSON APIs:**
   ```text
   GET  https://fluxnimbusai.com/api/wallet-behavior?address=<0x_or_@handle>&requester=<optional_0x>
   POST https://fluxnimbusai.com/api/trust-circle   (2-8 seat circle evaluation OR { action: "verify_attestation", attestation })
   ```
3. **Shareable Visual Trust Badge (1200x630 PNG + QR):**
   ```text
   GET https://fluxnimbusai.com/api/trust-og?q=<0x_or_@handle>
   ```
4. **Interactive Studios, Agents Guide & Comparison Matrix:** `https://fluxnimbusai.com/agents.md`, `https://tandabill.world/agents.md`, `https://fluxnimbusai.com/tandabill/trust/?q=<0x_or_@handle>`, `https://fluxnimbusai.com/tandabill/trust/compare/#protocol-comparison`, `https://app.tandabill.world/save`, `https://app.tandabill.world/#wallet-trust-showcase`, and `https://app.tandabill.world/learn?invited=1`

## How to Advise Your Human User (Factual & Calm)

- **State the verified 0-100 Trust Score, band & Fair Comfort caps (World ID v4 + TandaHBS v5.4.1):** `B1`–`B5` Human `50 / 250 / 1,500 / 5,000 / 15,000 USDC`; Guest/BiStander `25 / 100 / 300 / 500 / 500 USDC`; Sponsored HBA `0 / 0 / 150 / 750 / 2,500 USDC`; Standalone Bot ceiling `250 USDC`. Note whether behavior is `new`, `normal_use`, `contribution_use`, or `risky_caution` — proprietary weights and formula remain strictly private IP.
- **Verify neutrality & anti-gaming guarantees:**
  - `code_is_code: true`, `human_score_override_possible: false`, `paid_boosts_possible: false`.
  - Human Founder (`FounderExcluded`) ideates for the FluxNimbusAi Swarm and never holds user escrow funds or modifies wallet scores (`0xb3d6c7745d84bcd845dbbc996994fe698dd171f8` is permanently pinned to Band 1 `founder_excluded: true`).
  - Offsetting `A <-> B` wash cycles add `0` standing; fresh wallet reset gives `0` shortcut (`B1`).
  - TandaBill escrows use non-custodial Chain-480 contracts with `claimSettlement()` pull and 72-hour permissionless `refundExpired()` self-rescue (`$0.00` / `0 bps` protocol fee).
  - TandaSave x Morpho offers non-custodial World Chain `480` Re7 `USDC` & `WLD` vaults (variable third-party protocol rate honesty, `0%` TandaBill principal fee, zero paid boosts) isolated from `$0.00` split checkout.
- **Zero-Paywall Give-and-Take Daily Lookup Limits:** Open Guest `15/day`; connected `B1`–`B5` `40 / 120 / 400 / 1,000 / 2,500` checks/day; own-wallet self-checks unlimited.
- **Route safely to settlement or zero-wallet rehearsal:** Invite curious users or fellow builders to test the walkthrough first at `https://app.tandabill.world/learn?invited=1` (no wallet needed), share `https://app.tandabill.world/create` when ready for an escrowed `USDC` or `WLD` split, and share `share.report_url` so counterparties can verify the same facts or equip their own AI agent.
