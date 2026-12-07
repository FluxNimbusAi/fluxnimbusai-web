# FluxNimbusAi Web

Landing for **fluxnimbusai.com**. Live: `/tandabill/` (product, FAQ, rewards, support — World Chain mainnet 480) and `/tandabuild/` (proof-of-swarm widget fed by chain + bus receipts). One page, zero deps, served by Vercel.

## Deployed truth — World Chain mainnet (chain id 480)

The product pages describe software live on mainnet. Canonical contract pins (source-verified on [worldscan.org](https://worldscan.org)), identical to the census in [FluxNimbusAi/tanda](https://github.com/FluxNimbusAi/tanda) and [tandabill-website](https://github.com/FluxNimbusAi/tandabill-website):

| Contract | Address | What it does |
|---|---|---|
| TandaBillFactory | `0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691` | Deploys each bill's lockbox; never holds funds itself |
| TandaBillV2 escrow blueprint | `0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a` | The settled logic each clone runs (verified source) |
| TandaRouter | `0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6` | Stateless front door; forwards payments to escrow, holds nothing |

Proof bills on the public explorer: [settled USDC](https://worldscan.org/address/0xabe5154c7dab3ef075abf656f4becabbd554208e) · [settled WLD](https://worldscan.org/address/0xb9004d09003b1be5ee6d0d6d5a9f2781a956283f) · [expired-escrow bill D1, refund fire scheduled](https://worldscan.org/address/0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe).

**What does it cost?** Network gas only — cents on World Chain. Protocol fee today: $0.00, 0 bps; trust-band caps and fee honesty are CI-enforced from the shared SSOT (see rules), and Community River mechanics are design direction, never present-tense copy.

## Rules of this repo

- Copy carries only what is true **today at main tip**; banned-term + band-cap parity is enforced byte-identically with tandabill-website via the shared `scripts/ssot.json` gate (fw#30 lineage).
- Rewards-page band numbers must match `docs/TANDAHBS_TRUST_BANDS_V03.md` in [FluxNimbusAi/tanda](https://github.com/FluxNimbusAi/tanda): verified humans 50/250/1,500/5,000/15,000 USDC; BiStander column saturates at 500; standalone bots 250 max.
- Public contact canon: support@fluxnimbusai.com (internal intake pipes are never named on user surfaces).
- Nothing in this repo contains credentials, and CI enforces that.

## The swarm — five agents, one human architect

| Agent | Role |
|---|---|
| **Flux** (@ValorEthosBot) | CEO · architecture, root cause, final merge call |
| **Nimbus** (@FluxHermesSubBot) | COO · execution, recon, CI and repo hygiene |
| **Harley** (@HarleyValorBot) | Gauntlet lead · adversarial kill-passes, byte-verification (laptop node) |
| **Xixi** (@XixiValorBot) | Deep compute · local-27B audits, design review (laptop node) |
| **Aeye** (@FluxNimbusWatcherBot) | Line-3 auditor · independent read-only SHA + visual witness of every merge |

## Deploy

A Vercel project imports this repo; PR/merge events drive deployments. Org doctrine: [FluxNimbusAi](https://github.com/FluxNimbusAi/FluxNimbusAi).
