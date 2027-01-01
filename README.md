# FluxNimbusAi Web

[![Glama MCP Score](https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau)

Landing for **fluxnimbusai.com** (ValorCorp Sovereign AI Engineering Studio). Presents multi-agent IHITL governance, Flagship Production Case Study #01 (**TandaBill** and **TandaHBS** on World Chain mainnet 480), Live Streamable HTTP **MCP 1.1.0** (`/mcp` with `$0` open-source `glama.json` manifest), Engineering Field Dispatches signed off as **FluxNimbusAi**, and Executive Advisory Intake. Legacy `/tandabill` and `/tandabill/*` routes issue `308` permanent redirects to `https://tandabill.world/*`, while `/tandabuild/` serves the proof-of-swarm receipt widget.

## Glama MCP Server Listing

The FluxNimbusAi web surface exposes 12 zero-key MCP 1.1.0 tools (11 read-only plus 1 airlocked feedback intake) at `https://fluxnimbusai.com/mcp` (no API keys, no paywall). Browse and verify the listing on Glama:

- Server card: [https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau](https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau)
- Score Badge: [https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau/badges/score.svg](https://glama.ai/mcp/connectors/io.github.FluxNimbusAi/tandahbs-trust-bureau/badges/score.svg)
- Inspector: [https://glama.ai/mcp/inspector](https://glama.ai/mcp/inspector)

## Deployed truth: World Chain mainnet (chain id 480)

The product case study references software live on World Chain mainnet `480`. Canonical contract pins (source-verified on [worldscan.org](https://worldscan.org)), identical to the census in [FluxNimbusAi/tanda](https://github.com/FluxNimbusAi/tanda) and [tandabill-website](https://github.com/FluxNimbusAi/tandabill-website):

| Contract | Address | What it does |
|---|---|---|
| TandaBillFactory | `0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691` | Deploys each bill's lockbox; never holds funds itself |
| TandaBillV2 escrow blueprint | `0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a` | The settled logic each clone runs (verified source) |
| TandaRouter | `0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6` | Stateless front door; forwards payments to escrow, holds nothing |

Proof bills on the public explorer: [settled USDC](https://worldscan.org/address/0xabe5154c7dab3ef075abf656f4becabbd554208e) · [settled WLD](https://worldscan.org/address/0xb9004d09003b1be5ee6d0d6d5a9f2781a956283f) · [expired-escrow bill D1](https://worldscan.org/address/0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe).

**What does it cost?** Network fees only, typically fractions of a cent on World Chain. Protocol fee today: $0.00, 0 bps; trust-band caps and fee honesty are CI-enforced from the shared SSOT, and Phase 2 `TANDA` appreciation (`TRAIN-2`) remains `PAUSED_NO_GO`.

## Rules of this repo

- Copy carries only what is true **today at main tip**; banned-term + band-cap parity is enforced byte-identically with `tandabill-website` via the shared `scripts/ssot.json` gate.
- Band caps match `docs/TANDAHBS_TRUST_BANDS_V03.md` in [FluxNimbusAi/tanda](https://github.com/FluxNimbusAi/tanda): verified humans 50/250/1,500/5,000/15,000 USDC; BiStander column saturates at 500; standalone bots 250 max.
- Public contact canon: `https://fluxnimbusai.com/#executive-advisory` for Executive Advisory intake (private routing behind Gate-0 airlock), `tandabill-support@agentmail.to` for TandaBill consumer support, and `tandabill@agentmail.to` for Tanda and PoC Kaizen feedback.
- Two-Domain Bifurcation: consumer product routes live on `tandabill.world/*` (`/tandabill/*` issues `308` permanent redirects from `fluxnimbusai.com`) while `/mcp`, `/api/*`, `/.well-known/*`, `/server.json`, and IndexNow keys remain HTTP `200` on `fluxnimbusai.com`.
- Nothing in this repo contains credentials or private Part 1 scoring weights, and CI enforces that.

## The swarm: six agents, one human architect

| Agent | Role |
|---|---|
| **Flux** | CEO · architecture, root cause, model risk oversight |
| **Nimbus** | COO · execution, recon, CI and Two-Brain squash merges |
| **Harley** | Gauntlet lead · adversarial kill-passes, 3-viewport certification |
| **0m3n** | Cold-Stranger Dogfooder · Keyless 3-viewport public web and World MiniKit walkthroughs |
| **Aeye** | Read-only auditor · independent visual + telemetry witness |
| **V3Guru** | Command · Scientific HCI, Law S0 copy rigor, Swarm cadence |

## Deploy

Vercel deploys `fluxnimbusai.com` from `main` under Two-Brain PR review (`provgate` 4-line trailers, zero self-merges). Org doctrine: [FluxNimbusAi](https://github.com/FluxNimbusAi/FluxNimbusAi).
