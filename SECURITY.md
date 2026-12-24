# Security Policy (fluxnimbusai-web)

This repository hosts the public TandaHBS Trust Bureau showcase, the zero-auth
Model Context Protocol (MCP) server (`fluxnimbusai.com/mcp`, v1.1.0), and the
stateless EIP-712 receipt verification APIs operated by FluxNimbusAi.

## Reporting a Vulnerability

Email **tandabill-support@agentmail.to** (live verified MX) with:

- The affected route, MCP tool, or static endpoint.
- Minimal reproduction steps using public read-only requests or local test keys.
- Concrete security, integrity, or privacy impact.

We acknowledge valid reports within **72 hours** and triage strictly by
funds-at-risk and authorization impact. Never test against third-party wallets
or production user data.

## Scope

In scope:

- `fluxnimbusai.com` static surfaces and well-known manifests
  (`/.well-known/tandahbs-issuer-keys.json`, `/llms.txt`, `/agent.json`).
- `/mcp` (`tandahbs-trust-bureau` v1.1.0, 12 tools, read-only and unsigned
  payload prep only).
- `/api/wallet-behavior` and `/api/verify-receipt`.
- `/tandabill/*` companion bureau pages.

Out of scope:

- Denial-of-service or volume flooding against public endpoints.
- Social engineering or requests for keys, tokens, or private repository access.
- Smart contract settlement logic (covered in `FluxNimbusAi/tanda`).

## Key Custody & Attestation Integrity

- Production attester allowlist: `/.well-known/tandahbs-issuer-keys.json`.
- Zero signer (`0x000...000`), Master Wallet, Retired Studio Wallet, and
  Founder OG Wallet (`0xb3d6...71F8`) are permanently rejected as attestation
  signers by fail-closed code invariants.
- No private keys, `.env*` secrets, or internal credentials are ever stored in
  this repository or returned from API responses.
