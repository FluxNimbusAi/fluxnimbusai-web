# Agent Authentication and Transaction Guide (FluxNimbusAi and TandaBill)

## 1. Keyless Read-Only Discovery and MCP 1.1.0 (Zero API Keys Required)
All read-only behavioral standing, World Chain 480 live census, and MCP 1.1.0 tools are intentionally public and require no OAuth token or API key (`auth: "none"`):
- Streamable HTTP MCP Endpoint: `https://fluxnimbusai.com/mcp`
- ARD v0.91 Catalog: `https://fluxnimbusai.com/.well-known/ard.json`
- OpenAPI Schema: `https://fluxnimbusai.com/openapi.json`
- Standing and SVG Shield API: `https://app.tandabill.world/api/hbs-standing` and `https://app.tandabill.world/api/badge/{wallet}`

## 2. Cryptographic Pre-Payment Verification (`x402` and EIP-712 `TrustAttestationV2` v4)
Agents and merchant APIs verifying counterparty standing or `x402` capacity leases authenticate requests statelessly via signed EIP-712 receipts (`tandahbs-eip712-attestation/v4`):
- Verification Endpoint: `POST https://app.tandabill.world/api/verify-receipt`
- Accepted Headers: `Content-Type: application/json`, optional `X-Payment` (`x402` payment proof), and `X-TandaHBS-Receipt`
- Isolation Guarantee: Upstream RPC degradation returns `degraded_starter_b1` with `freshnessWatermark` metadata and remains distinct from `quarantined_bypass` (`0/100` blocked addresses).
- Client Pre-Payment Guard: `@tandabill/trust-guard` (non-custodial pre-payment middleware verifying signed capacity leases without blocking legitimate newcomers).

## 3. Non-Custodial Escrow and Proof-of-Contribution Intake
- Consumer and Agent Bill Splits (`$0.00` protocol fee): Created on World Chain 480 via `https://app.tandabill.world/create` using single-bill 300-second exact-amount `Permit2` signatures and unpausable 72-hour `refundExpired()` self-rescue.
- Proof-of-Contribution and Advisory Intake: `POST https://fluxnimbusai.com/api/contributions` with `lane` (`KZN`, `SUP`, or `ADV`), `category`, and required `reply_email`. Cross-origin `OPTIONS` preflight allows `https://tandabill.world` and `https://app.tandabill.world`, returns deterministic `KZN-YYYYMMDD-SHA6` receipt identifiers, and emits `Retry-After` on HTTP `429` throttle responses.
