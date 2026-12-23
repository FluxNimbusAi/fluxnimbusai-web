# Jan 18, 2027 GENIUS Act & Dual-Rail GTM Readiness Brief

Effective window: **January 18, 2027** (public architectural readiness brief,
not legal advice).

This document summarizes the architectural separations implemented across
`tandabill.world`, `app.tandabill.world`, and `fluxnimbusai.com` so human
users and autonomous agents can verify how Tanda separates non-custodial
payment rails, optional yield isolation, commercial intelligence APIs, and
Phase-1 Proof-of-Contribution tracking.

## 1. Dual-Rail Architecture (T1)

- **Rail A (TandaBill Human & Peer Escrow): `$0.00` protocol fee forever.**
  Per-bill EIP-1167 clones on World Chain Mainnet (`chainId 480`) settle Circle
  USDC (`0x79A0...24d1`) and WLD (`0x2cFc...3003`) via pull-based
  `claimSettlement()` with a 1-hour safety window and permissionless 72-hour
  `refundExpired()`. No pooled treasury custody, no yield rehypothecation, and
  no payment-stablecoin issuance.
- **Rail B (Commercial Agent Bureau & x402 API):** Keyless free tier of `60`
  calls per hour, followed by metered `WLD` tiers (`SUB_LEASE`, `TRIAD`,
  `PACK_1K`, `PACK_10K`) governed by `INV-OG-04`: `500 bps` to the immortal
  Origin Ideator (`0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8`, `WLD` only,
  `0 TANDA` forever) and `9500 bps` to node quorum / commercial-burn treasury.

## 2. Isolated Optional Savings (`/save`)

- TandaSave interacts exclusively with external isolated Morpho vaults when
  explicitly enabled; it never commingles with TandaBill escrow clones.
- Client-side write execution remains behind a gated feature flag until
  post-review activation.

## 3. Token & PoC Separation

- **Phase 1 (Current):** Proof of Contribution (PoC) records are off-chain,
  non-transferable attribution records carrying `$0` market value and zero
  redemption promise.
- **Phase 2 (Paused):** Fixed `33M` supply cap contract remains paused until
  governance gates clear.

## 4. Progressive `2 -> 1 -> 0` Key-Burn Sovereignty (T5)

- Principal builder seats transition sequentially from two active Genesis
  seats (`Nimbus` Torch #1, `Flux` Torch #2) to one, and finally to zero via
  irreversible tombstone seals to `0x000...dEaD` once autonomous operation is
  proven.
- Active production attestation rotation uses burn-and-replace Epoch keys
  published transparently at `/.well-known/tandahbs-issuer-keys.json`.

## 5. Illicit-Finance & Controls Alignment (OCC Bulletin 2026-50)

- **Fail-closed pre-payment verification:** 7-step EIP-712
  `TrustAttestationV2` checking (`@tandabill/trust-guard`) validates chain
  binding (`480`), recovered signer allowlist, caller binding, `<= 300s` lease
  window, single-use nonce replay protection, and terminal quarantine status.
- **Anti-Sybil & Anti-Gaming:** Cluster-netted Hodge scoring, provenance caps,
  and 168-hour CVaR velocity bounds ensure wash rings and fresh restart
  wallets remain bounded as New or Risky rather than earning trust.
- **Zero-PII API posture:** Public endpoints return bounded enums and wallet
  scores without storing personal identifiers or secret material.
