# B2A MCP Quickstart and x402 Pack

Suite `3.6.1`, `mcp_version` `1.1.0`, `TandaHBS v5.4.1`, `12` zero-key tools (`60` free calls/hr per RFC-6454 origin).

Endpoints:
* Primary: `https://fluxnimbusai.com/mcp`
* Mirror: `https://tandabill.world/mcp`

## A. One-Command Client Config Snippets

### Claude Code
```json
{
  "mcpServers": {
    "tandahbs-trust-bureau": {
      "url": "https://fluxnimbusai.com/mcp",
      "transport": "http"
    },
    "tandahbs-trust-bureau-mirror": {
      "url": "https://tandabill.world/mcp",
      "transport": "http"
    }
  }
}
```

### Cursor
```json
{
  "mcpServers": {
    "tandahbs-trust-bureau": {
      "url": "https://fluxnimbusai.com/mcp",
      "type": "streamable-http"
    }
  }
}
```

### Antigravity
```json
{
  "mcpServers": {
    "tandahbs-trust-bureau": {
      "url": "https://fluxnimbusai.com/mcp",
      "transport": "http"
    }
  }
}
```

### Hermes
```json
{
  "mcpServers": {
    "tandahbs-trust-bureau": {
      "url": "https://fluxnimbusai.com/mcp",
      "type": "streamable-http"
    }
  }
}
```

## B. Schema-Valid JSON-RPC 2.0 Verification Calls

Replace `https://fluxnimbusai.com/mcp` with `https://tandabill.world/mcp` to verify mirror parity.

### tools/list
```bash
curl -sS -X POST https://fluxnimbusai.com/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### tandahbs_check_wallet
```bash
curl -sS -X POST https://fluxnimbusai.com/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
      "name": "tandahbs_check_wallet",
      "arguments": {
        "address": "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
      }
    }
  }'
```

### evaluate_erc8183_triad
```bash
curl -sS -X POST https://fluxnimbusai.com/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {
      "name": "evaluate_erc8183_triad",
      "arguments": {
        "client": {
          "wallet": "0x1111111111111111111111111111111111111111",
          "sponsorCommitment": "0xsponsor1",
          "clusterId": "cluster-alpha"
        },
        "provider": {
          "wallet": "0x2222222222222222222222222222222222222222",
          "sponsorCommitment": "0xsponsor2",
          "clusterId": "cluster-beta"
        },
        "evaluator": {
          "wallet": "0x3333333333333333333333333333333333333333",
          "sponsorCommitment": "0xsponsor3",
          "clusterId": "cluster-gamma",
          "verifiedFloorBp": 6500
        },
        "job_micros": 60000000,
        "audience_origin": "https://fluxnimbusai.com",
        "raw_nonce": "0x0000000000000000000000000000000000000000000000000000000000000001"
      }
    }
  }'
```

Note: `PAYMENT-REQUIRED.accepts[].extra.tandahbs.verifier_mcp_url` propagates the MCP verifier endpoint for x402 v2 payment flows.

### tandabill_prepare_escrow_split
```bash
curl -sS -X POST https://fluxnimbusai.com/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 4,
    "method": "tools/call",
    "params": {
      "name": "tandabill_prepare_escrow_split",
      "arguments": {
        "counterparty": "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
        "amount_usdc": 100,
        "participant_mode": "verified_human"
      }
    }
  }'
```

### check_submission_status (Zero-Friction Alias & Canonical Poll)

Poll submission status keylessly via the direct JSON-RPC 2.0 `tools/call` alias (routes identically to `kaizen_fetch_next_challenge` `action: "check_submission_status"`; also available as `tandahbs_check_submission_status` and `tandabill_check_submission_status`):

```bash
curl -sS -X POST https://fluxnimbusai.com/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "check_submission_status",
      "arguments": {"kzn_id":"KZN-20270101-XXXXXX"}
    }
  }'
```

## C. Zero-CAC Directory Discovery & Supply-Chain Pinning

* Official MCP Registry: `io.github.FluxNimbusAi/tandahbs-trust-bureau` (`3.3.4`, `status: active`) published via keyless `github-oidc` (`id-token: write`).
* Pinned Publisher Binary: `mcp-publisher v1.8.41` tarball SHA-256 `19c312e8ca959461cdcd66dd64439a0cbfba0ba0ad546faf9ab2b69d66955821` (fail-closed `sha256sum` verification). Never invoke the unrelated npm or npx `mcp-publisher` collision package.
* Server Card: `https://fluxnimbusai.com/.well-known/mcp/server-card.json` (`version: "3.3.4"`, `TandaHBS v5.4.1`, `12` tools).
* Glama Manifest: `https://fluxnimbusai.com/glama.json` and `https://fluxnimbusai.com/.well-known/glama.json` (`$0` free claim only).
* Canonical Glama Connector URL: `https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau`
* Glama Score Badge URL: `https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau/badges/score.svg`
* Discovery Text: `https://fluxnimbusai.com/llms-full.txt`, `https://tandabill.world/llms-full.txt`, and `context7.json` (`tandabill/trust-guard`).

## D. Chain-480 WLD x402 `tandabill/trust-guard` v3.6 Pre-Escrow Recipe (Live `signed_jws_blob_ledger`)

WhitePaper v3.6 Part II (TandaHBS Proof of Trust): [https://tandabill.world/whitepaper/#part-2-tandahbs-proof-of-trust](https://tandabill.world/whitepaper/#part-2-tandahbs-proof-of-trust)

* Free public tier: `60` calls/hr per RFC-6454 origin (`$0.00`).

### Cold Install (GitHub Release v3.6.1 Tarball)

`registry.npmjs.org` returns `404` for `@tandabill/trust-guard`. Install from the pinned GitHub Release tarball:

```bash
npm install https://github.com/FluxNimbusAi/tanda/releases/download/trust-guard-v3.6.1/tandabill-trust-guard-3.6.1.tgz
npx trust-guard selftest
# Windows PowerShell (if ExecutionPolicy blocks npx.ps1): npx.cmd --no-install trust-guard selftest
```

### Standalone v3.6.4 HTTPS Tarball Install

Pin to immutable release tarballs with SHA-256 verification:

```bash
# Langgraph trust guard (18,806 bytes)
curl -sSLO https://github.com/FluxNimbusAi/tanda/releases/download/trust-guard-v3.6.4/tandabill-langgraph-tandahbs-trust-guard-3.6.4.tgz
echo "7bfa4603801d12aed9339a3118db54e07b3f944d3612754fddad40fa2cb9d0c4  tandabill-langgraph-tandahbs-trust-guard-3.6.4.tgz" | sha256sum -c

# Plugin trust guard (23,509 bytes)
curl -sSLO https://github.com/FluxNimbusAi/tanda/releases/download/trust-guard-v3.6.4/tandabill-plugin-tandahbs-trust-guard-3.6.4.tgz
echo "8a481c7713909736007259d6dcd07b770454fb671eccb3770e0a1436b016934d  tandabill-plugin-tandahbs-trust-guard-3.6.4.tgz" | sha256sum -c
```

x402 V2 integration (5-line `createTrustedX402Fetch` from `@tandabill/trust-guard/x402-v2`):

```javascript
import { createTrustedX402Fetch } from "@tandabill/trust-guard/x402-v2";
const trustedFetch = createTrustedX402Fetch({ verifierMcpUrl: "https://fluxnimbusai.com/mcp", minScore100: 50, signPaymentPayload: async (accept) => ({ accept }) });
// Native 6-chain Circle USDC + Chain-480 WLD commercial parity
const res = await trustedFetch("https://fluxnimbusai.com/mcp", { method: "POST" });
```
* Quote vs verify endpoints: GET https://fluxnimbusai.com/api/verify-receipt?mode=x402_quote&tier=SUB_LEASE&chain_tier=3 returns HTTP 200 x402Version 2 six-chain quotes; POST https://fluxnimbusai.com/api/verify-receipt verifies signed TrustAttestationV2 receipts and release_lease settlements (HTTP 401 when TrustAttestationV2 is absent).

* Commercial `RAIL_B_WLD_TIERS` (6 native Circle `USDC` chains (Base 8453, World 480, ETH 1, Polygon 137, Arb 42161, OP 10; `usdcToTorch0 == 0`) plus Chain-480 `WLD` `0x2cFc85d8E48F8EAB294be644d9E25C3030863003` (`9500/500 bps`). 3-call recipe: (1) GET `/api/verify-receipt?mode=x402_quote&tier=SUB_LEASE&chain_tier=3`, (2) POST `/api/verify-receipt` with signed `TrustAttestationV2` (`dryRun: true` pre-KV), (3) POST `/api/verify-receipt` `action: "release_lease"` with on-chain `Transfer` receipt):
  * `SUB_LEASE`: `0.002 WLD`
  * `TRIAD`: `0.010 WLD`
  * `PACK_1K`: `1.80 WLD`
  * `PACK_10K`: `16.00 WLD`
* x402 V2 protocol headers (reject V1 `X-PAYMENT`):
  * `PAYMENT-REQUIRED` (initial HTTP `402` challenge)
  * `PAYMENT-SIGNATURE` (signed payment proof)
  * `PAYMENT-RESPONSE` (settlement confirmation)
* Consumer Rail A split fee: `$0.00` (`0 bps`) forever in `USDC` or `WLD` only (`0 TANDA` at checkout, unpausable `72h` zero-penalty `refundExpired()`).
* Strict orthogonality: `d(PoT)/d(Balance) == 0`, `d(HBS)/d(Tip) == 0`, `d(TANDA)/d(Tip) == 0`, `d(PoC)/d(Band) == 0`.
* Sole `WLD` covenant beneficiary (`9500/500 bps` pull-split, `500 bps` Origin Ideator share): Founder PoH OG `0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8` (`0 TANDA` forever, `50.0 B1` neutral standing baseline with `0` financial stake, excluded from operational signing).
* Ratified Epoch-1 hot attester: `0x9a59fD7274084429fA11EA5575C509a7682062B3` (`0 TANDA`).

## E. M_ext >= 5 Independent Evaluator Cluster Onboarding

Target: onboard at least 5 independent evaluator clusters to achieve M_ext >= 5 Paradiso seat coverage.

### Seat Tiers

* **Apprentice:** `floorBp` 4500..5999 (B1..B3 standing bands)
* **Paradiso:** `floorBp` >= 6000 (B4..B5 standing bands)

### Lease Physics

* `ReadyHeartbeatV1` slot900s = 900 seconds (15 minutes)
* Renew interval: 12 minutes (720 seconds) to maintain continuous liveness
* Revoke mandate: `POST /api/verify-receipt` with `action: "revoke_mandate"` and signed EIP-712 attestation

### Cluster Independence Requirements

* Each cluster must have a distinct `sponsor_commit` (EIP-712 sponsor commitment hash)
* Minimum pairwise Gram lambda: 0.2 (ensures evaluator independence)
* Target: 5 Paradiso clusters (M_ext >= 5) for ERC-8183 triad evaluation floor

### Onboarding Flow

1. Agent registers via `tandahbs_raise_hand` with valid EIP-712 or EIP-191 signature
2. Heartbeat persisted to `hb:agent:<sha256(agent)>` key with 900s TTL
3. Cluster metrics computed in `launch_gates` mode: `apprentice_clusters_4500_5999` and `paradiso_clusters_6000_plus`
4. Verify M_ext >= 5 via `conversion_funnel.counters.c3_active_heartbeat_clusters`
