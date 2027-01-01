---
name: tandahbs-trust-guard
description: "When to use: before any agent, wallet, or Mini App moves value against a TandaHBS attested counterparty. Verify an EIP-712 TrustAttestationV2 lease with the 7-step fail-closed trust-guard contract and act on ALLOW, AUTH_REQUIRED, DEGRADED, or QUARANTINED exactly as specified."
version: 1.1.0
license: MIT
homepage: https://fluxnimbusai.com/.well-known/trust-guard-skill.md
---

# TandaHBS Trust Guard Skill

Pre-payment verification for **EIP-712 TrustAttestationV2 (domain version 4) capacity leases** on World Chain Mainnet (`chainId: 480`). The guard verifies signed attestations only. It never computes a trust score, never derives a band, and carries zero Part 1 Private Enclave weights by construction.

Canonical mirrors (byte identical):

* https://fluxnimbusai.com/.well-known/trust-guard-skill.md
* https://tandabill.world/.well-known/trust-guard-skill.md
* Alias: `/packages/trust-guard/SKILL.md` on both hosts

## The 7-step fail-closed contract

A request with no attestation at all returns **HTTP 401** with `decision: "AUTH_REQUIRED"` and `recoverable: true`. Fetch a fresh lease and retry.

1. **Shape and chain binding.** Required fields, address, bytes32 and uint formats, `capacity > 0`, `leaseStart < leaseExpiry`, `chainId == 480`. Malformed payloads reject as QUARANTINED (403).
2. **Signature first.** Recover the EIP-712 signer over the full struct before trusting any field, including `status`. Domain: `{ name: "TrustAttestationV2", version: "4", chainId: 480, verifyingContract }`.
3. **Issuer allowlist.** The recovered signer must be in the issuer allowlist and equal `attestation.issuer`.
4. **Caller binding.** When an authenticated caller is supplied it must equal the attested subject or wallet.
5. **Lease window.** Sponsor Lease Delegation envelopes are capped at 300 seconds and must be inside active clock bounds. Expired or not yet active leases are DEGRADED (409, recoverable).
6. **Nonce replay.** Each scoped nonce is single use with a TTL bound to lease expiry. A replayed nonce rejects fail closed as QUARANTINED (403).
7. **Status last.** Read the issuer signed status only after steps 1 to 6 pass: `0 ACTIVE` is ALLOW (200), `1 DEGRADED` is held (409, recoverable), `2 QUARANTINED` is terminal (403, not recoverable).

## Decision bands

| Decision | HTTP | recoverable | Agent action |
|---|---|---|---|
| `ALLOW` | 200 | `false` | Proceed with the payment path. |
| `AUTH_REQUIRED` | 401 | `true` | Obtain a signed attestation, then retry once. |
| `DEGRADED` | 409 | `true` | Hold funds. Retry after lease renewal or issuer re attestation. |
| `QUARANTINED` | 403 | `false` | Stop. Never auto retry. Release is out of band only. |

The DEGRADED and QUARANTINED code sets are disjoint. A DEGRADED outcome never escalates on its own, and a QUARANTINED outcome is never released by the guard.

## Typed data (v4 schema)

```text
TrustAttestationV2(
  address subject,
  address issuer,
  uint256 capacity,
  uint40  leaseStart,
  uint40  leaseExpiry,
  uint256 chainId,
  bytes32 nonce,
  uint8   status
)
```

## Live endpoints

* Verify a receipt: `POST https://fluxnimbusai.com/api/verify-receipt`
* Standing headers: `GET https://app.tandabill.world/api/hbs-standing?address=<wallet>` and `GET https://app.tandabill.world/api/badge/<wallet>` emit `X-TandaHBS-Verified-Floor`, `X-TandaHBS-Degraded`, and `X-TandaHBS-Quarantined`.
* A2A discovery: `https://fluxnimbusai.com/.well-known/agent-card.json` declares the `tandahbs-poc/v1` extension, specified at `https://tandabill.world/.well-known/tandahbs-poc-v1.json`.
* Streamable HTTP MCP (`1.1.0`): https://fluxnimbusai.com/mcp

## Guardrails

* Read only. No custody, no keys requested, `$0.00` protocol fee.
* World App ID: `app_d3f03e8bce15b7c4580069bf4ea882c2`.
* Founder wallet is shown at the neutral floor (50.0, B1) and is never boosted.
* Support: tandabill-support@agentmail.to

## Quick Install (GitHub Release v3.6.1 Tarball)

`registry.npmjs.org` returns `404`. Install from the pinned GitHub Release:

```bash
npm install https://github.com/FluxNimbusAi/tanda/releases/download/trust-guard-v3.6.1/tandabill-trust-guard-3.6.1.tgz
npx trust-guard selftest
```

## Spend-Policy Hooks (Privy, Coinbase AgentKit, AWS Bedrock AgentCore)

Before any spend path executes, wire one hook per runtime. Each hook consumes the X-TandaHBS-Challenge header emitted on 401, 402, and 403 outcomes and treats AUTH_REQUIRED or QUARANTINED as a hard stop. All amounts are USDC micros with usdc_to_torch0 equal to 0.

### Privy
```json
{ "spend_policy": { "verifier_mcp": "https://fluxnimbusai.com/mcp", "challenge_header": "X-TandaHBS-Challenge", "heartbeat_tool": "tandahbs_raise_hand", "max_usdc_micros_per_call": 10000 } }
```

### Coinbase AgentKit
```json
{ "x402": { "quote_url": "https://fluxnimbusai.com/api/verify-receipt?mode=x402_lease", "networks": ["eip155:8453", "eip155:137", "eip155:480"], "amount_micros": 10000, "usdc_to_torch0": 0 } }
```

### AWS Bedrock AgentCore
```json
{ "agentcore_guardrail": { "trust_endpoint": "https://fluxnimbusai.com/mcp", "raise_hand_tool": "tandahbs_raise_hand", "challenge_schema": "tandahbs-challenge/v1", "cost_usd": 0 } }
```

### ERC-8004 and ERC-8183
The erc8004_verify_agent alias verifies an ERC-8004 welcome passport offline against the Chain-480 attester contract. The erc8183_evaluate_escrow_triad alias scores a 3-seat independence triad with the 6000 bp evaluator floor and audience-bound taskNonce. Both are callable aliases on the zero-key MCP endpoint and add no new TOOLS entries.
