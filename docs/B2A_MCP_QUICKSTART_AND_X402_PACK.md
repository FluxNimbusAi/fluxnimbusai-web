# B2A MCP Quickstart and x402 Pack

Suite `3.3.4`, `mcp_version` `1.1.0`, `TandaHBS v5.4.1`, `12` zero-key tools (`60` free calls/hr per RFC-6454 origin).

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

## C. Zero-CAC Directory Discovery & Supply-Chain Pinning

* Official MCP Registry: `io.github.FluxNimbusAi/tandahbs-trust-bureau` (`3.3.4`, `status: active`) published via keyless `github-oidc` (`id-token: write`).
* Pinned Publisher Binary: `mcp-publisher v1.8.41` tarball SHA-256 `19c312e8ca959461cdcd66dd64439a0cbfba0ba0ad546faf9ab2b69d66955821` (fail-closed `sha256sum` verification). Never invoke the unrelated npm or npx `mcp-publisher` collision package.
* Server Card: `https://fluxnimbusai.com/.well-known/mcp/server-card.json` (`version: "3.3.4"`, `TandaHBS v5.4.1`, `12` tools).
* Glama Manifest: `https://fluxnimbusai.com/glama.json` and `https://fluxnimbusai.com/.well-known/glama.json` (`$0` free claim only).
* Discovery Text: `https://fluxnimbusai.com/llms-full.txt`, `https://tandabill.world/llms-full.txt`, and `context7.json` (`tandabill/trust-guard`).

## D. Chain-480 WLD x402 `tandabill/trust-guard` v3.6 Pre-Escrow Recipe

WhitePaper v3.6 Part II (TandaHBS Proof of Trust): [https://tandabill.world/whitepaper/#part-2-tandahbs-proof-of-trust](https://tandabill.world/whitepaper/#part-2-tandahbs-proof-of-trust)

* Free public tier: `60` calls/hr per RFC-6454 origin (`$0.00`).

### Cold Install (GitHub Release v3.6.1 Tarball)

`registry.npmjs.org` returns `404` for `@tandabill/trust-guard`. Install from the pinned GitHub Release tarball:

```bash
npm install https://github.com/FluxNimbusAi/tanda/releases/download/trust-guard-v3.6.1/tandabill-trust-guard-3.6.1.tgz
npx trust-guard selftest
# Windows PowerShell (if ExecutionPolicy blocks npx.ps1): npx.cmd --no-install trust-guard selftest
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
* Consumer Rail A split fee: `$0.00` (`0 bps`) forever in `USDC` or `WLD` only (`0 $TANDA` at checkout, unpausable `72h` zero-penalty `refundExpired()`).
* Strict orthogonality: `d(PoT)/d(Balance) == 0`, `d(HBS)/d(Tip) == 0`, `d(TANDA)/d(Tip) == 0`, `d(PoC)/d(Band) == 0`.
* Sole `WLD` covenant beneficiary (`9500/500 bps` pull-split, `500 bps` Origin Ideator share): Founder PoH OG `0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8` (`0 $TANDA` forever, `50.0 B1` neutral standing baseline with `0` financial stake, excluded from operational signing).
* Ratified Epoch-1 hot attester: `0x9a59fD7274084429fA11EA5575C509a7682062B3` (`0 $TANDA`).
