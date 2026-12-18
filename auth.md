# FluxNimbusAi Agent Authentication and x402 Receipt Guide

Last updated: 2026-12-18
Base domain: `https://fluxnimbusai.com`
Protected resource metadata (RFC 9728): `https://fluxnimbusai.com/.well-known/oauth-protected-resource`
ARD catalog (v0.91): `https://fluxnimbusai.com/.well-known/ard.json`

## Discover

Read `https://fluxnimbusai.com/.well-known/oauth-protected-resource` and `https://fluxnimbusai.com/.well-known/ard.json` to inspect supported resources, MCP tools, OpenAPI specs, and pricing (`https://fluxnimbusai.com/pricing.md`). All read-only analytics and split-preparation endpoints on `fluxnimbusai.com` are intentionally keyless (`authorization_servers: []`, zero API keys, zero paywall).

## Pick a method

1. **Keyless public read (default):** Call Streamable HTTP MCP 1.1.0 (`POST https://fluxnimbusai.com/mcp`), `GET https://fluxnimbusai.com/api/wallet-behavior`, and `GET https://fluxnimbusai.com/api/contributions` with no credentials.
2. **Pre-payment receipt verification (x402 and EIP-712):** When interacting with payment-gated receivers or `@tandabill/trust-guard`, attach `X-Payment` (x402 challenge payload) or `X-TandaHBS-Receipt` (EIP-712 `TrustAttestationV2`, version `4`, World Chain `480`) and verify statelessly via `POST https://app.tandabill.world/api/verify-receipt`.
3. **Structured intake submission:** Send `POST https://fluxnimbusai.com/api/contributions` with a required `reply_email` for `KZN`, `SUP`, or `ADV` lanes. Pass `Idempotency-Key` for safe retries and `?sandbox=1` for non-destructive dry runs.

## Register

No account registration or API key signup is required for public MCP or REST reads. For private enterprise advisory or Wave-0 PoC Kaizen follow-up, supply a valid `reply_email` in `POST https://fluxnimbusai.com/api/contributions` (deterministic receipt minted as `KZN-YYYYMMDD-SHA6`).

## Claim

On-chain escrows and standing badges on World Chain `480` use non-custodial user wallets and optional World ID `v4` Proof-of-Humanity claims directly inside `https://app.tandabill.world`. FluxNimbusAi never collects seed phrases, private keys, or custodial deposits.

## Exchange

Keyless read routes do not issue OAuth bearer tokens (`token_exchange: not_required`). When using EIP-712 `TrustAttestationV2` (`v4`) capacity leases, pass the signed attestation object and signature directly to `@tandabill/trust-guard` or `POST https://app.tandabill.world/api/verify-receipt`.

## Use the access_token

Public read tools require no `Authorization` header. For protected downstream integrations enforcing `@tandabill/trust-guard`, include the signed lease headers (`X-Payment` or `X-TandaHBS-Receipt`) on each request and honor `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, and `Retry-After` response headers.

## Errors

All API errors return structured JSON containing `ok: false`, `code`, `error`, and resolution context:
* `400 INVALID_CONTRIBUTION_PAYLOAD`: Malformed JSON, missing `reply_email` on `KZN`/`SUP`/`ADV`, or invalid `Idempotency-Key`.
* `403 KEY_CUSTODY_BOUNDARY_DENY` or `QUARANTINED`: Terminal custody boundary violation or invalid/untrusted/quarantined attestation (`recoverable: false`).
* `409 DEGRADED`: Recoverable lease issue (not yet active, expired, or issuer status degraded; `recoverable: true`, retry after renewal).
* `422 PROMPT_INJECTION_QUARANTINE`: Instruction or control-tag payload blocked by Gate-0 airlock.
* `429 contrib_daily_limit_reached`: Daily caller quota reached; honor `Retry-After: 3600`.
