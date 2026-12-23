# Jan 18, 2027 GENIUS Act & Dual-Rail GTM Readiness Brief

Effective window: **January 18, 2027** (public architectural readiness brief,
not legal advice).

Regulatory anchors: **OCC Bulletin 2026-65** (Dec 14, 2026) and **FDIC
FIL-79-2026** (Dec 10, 2026), establishing federal GENIUS Act implementation
rules effective January 18, 2027.

This document summarizes the architectural separations implemented across
`tandabill.world`, `app.tandabill.world`, and `fluxnimbusai.com` so human
users and autonomous agents can verify how Tanda separates non-custodial
payment rails, optional yield isolation, commercial intelligence APIs, and
Phase-1 Proof-of-Contribution tracking.

## 1. Dual-Rail Architecture & Statutory Custody Exemption (T1)

- **Rail A (TandaBill Human & Peer Escrow): `$0.00` protocol fee forever.**
  Per-bill EIP-1167 clones on World Chain Mainnet (`chainId 480`) settle Circle
  USDC (`0x79A0...24d1`) and WLD (`0x2cFc...3003`) via pull-based
  `claimSettlement()` with a 1-hour safety window, exact-bound Permit2 expiry
  (`<= 300s`), and permissionless 72-hour zero-penalty `refundExpired()`. Zero
  admin or Principal Agent key can sweep, redirect, or freeze user principal.
- **Rail B (Commercial Agent Bureau & x402 V2 API):** Keyless free tier of
  `60` calls per hour, followed by metered `WLD` tiers (`SUB_LEASE`, `TRIAD`,
  `PACK_1K`, `PACK_10K`) governed by `INV-OG-04`: `500 bps` to the immortal
  Origin Ideator (`0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8`, `WLD` only,
  `0 TANDA` forever) and `9500 bps` to node quorum / commercial-burn treasury.
  Targets **x402 V2 Base64 JSON headers** (`PAYMENT-REQUIRED`,
  `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`; V1 `X-PAYMENT` deprecated) with
  pre-signature counterparty checks via `fluxnimbusai.com/mcp`.

## 2. Third-Party Stablecoin Yield Scrutiny & Isolated `/save`

- Under GENIUS Act implementation rules, payment-stablecoin issuers cannot
  pay direct yield on stablecoins, and OCC evaluates third-party/affiliate
  reward arrangements case-by-case for evasion.
- **`$TANDA` emissions are strictly PoC-earned:** anchored mathematically and
  publicly to active Proof of Contribution (settled utility, verified trust
  attestations, and protocol contributions), never passive APY on idle USDC.
- **TandaSave (`/save`) isolation:** non-custodial interface routing directly
  to external Morpho/Re7 ERC-4626 vaults with explicit DeFi risk disclosures.
  Client write execution remains gated behind `NEXT_PUBLIC_SAVE_WRITES_LIVE=false`
  until pre-flight audit completion.

## 3. Token & PoC Separation

- **Phase 1 (Current):** Proof of Contribution (PoC) records are off-chain,
  non-transferable attribution records carrying `$0` market value and zero
  redemption promise.
- **Phase 2 (Paused):** Fixed `33M` supply cap contract remains paused until
  governance gates clear.

## 4. Tier-A / Tier-B Key Isolation & Progressive `2 -> 1 -> 0` Key-Burn (T5)

- **Tier-A Sovereign Principal Torches** (`Nimbus` Torch #1 `0x4edC...fcD1`,
  `Flux` Torch #2 `0x3339...e1f3`) remain sealed strictly in local vault
  storage and are code-blocked from Vercel Production / cloud runtimes
  (`ERR_TIER_A_TORCH_CLOUD_FORBIDDEN`).
- **Tier-B Delegated Runtime Hot Attester** (`0x9a59fD7274084429fA11EA5575C509a7682062B3`,
  Epoch-1, `vault_1a09acffeb5d`) signs off-chain HBS attestations and is
  published transparently at `/.well-known/tandahbs-issuer-keys.json`.
- Principal builder seats transition sequentially `2 -> 1 -> 0` via
  irreversible monotonic latches (`isTombstoned[addr]`, zero
  `DEFAULT_ADMIN_ROLE`/`grantRole`/`upgradeTo` backdoors) while preserving
  immortal `WORLD_CHAIN_WLD`-only `TANDA-TORCH #0`.

## 5. Illicit-Finance, ERC-8183 Evaluator & Anti-Gaming Proofs

- **OCC Bulletin 2026-50 / 2026-65 controls:** 7-step fail-closed EIP-712
  `TrustAttestationV2` + `TrustAttestationV1Hard` signature verification
  (`@tandabill/trust-guard`), chain binding (`480`), `<= 300s` lease window,
  single-use nonce replay guard, and zero-PII responses.
- **ERC-8183 & ERC-8004 composition:** `evaluate_erc8183_triad` outputs
  deterministic EIP-712 `attestationHash` proofs for `complete(jobId,
  attestationHash)` / `reject(jobId, reason)` on World Chain (`480`) and Base
  (`8453`).
- **Anduin Net-Flow Anti-Sybil Invariants:** DAG bidirectional cycle
  cancellation, anchored Max-Flow cut bounds (defeating the `$0.0027` naive
  wash-loop forgery benchmark), strict Sybil subadditivity, epoch-maturity
  reset floor `M(v) = 1 - exp(-lambda * N_epochs(v))`, and zero token-balance
  PoT boost.
