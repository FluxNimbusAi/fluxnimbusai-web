export const config = {
  runtime: "edge",
  matcher: [
    "/((?!api/|assets/|mcp(?:/|$)|well-known/|\\.well-known/|skills/|packages/|lib/|llms|agents\\.md|auth\\.md|AUTH\\.md|pricing\\.md|openapi\\.json|server\\.json|glama\\.json|context7\\.json|4f8a2e9c71d34b60a5e819c2d70f3b84\\.txt|sitemap\\.xml|robots\\.txt|favicon\\.).*)",
  ],
};

function parseQuality(rawParam) {
  if (!rawParam) return 1;
  var m = /q=([0-9]*\.?[0-9]+)/i.exec(rawParam);
  if (!m) return 1;
  var n = Number(m[1]);
  return Number.isFinite(n) ? Math.max(0, Math.min(1, n)) : 0;
}

export function prefersMarkdown(acceptHeader) {
  if (!acceptHeader || typeof acceptHeader !== "string") return false;
  var mdQ = -1;
  var htmlQ = 0;
  var parts = acceptHeader.split(",");
  for (var i = 0; i < parts.length; i++) {
    var segs = parts[i].trim().split(";");
    var mime = (segs[0] || "").trim().toLowerCase();
    var q = parseQuality(segs.slice(1).join(";"));
    if (mime === "text/markdown" || mime === "text/x-markdown") {
      if (q > mdQ) mdQ = q;
    } else if (mime === "text/html") {
      if (q > htmlQ) htmlQ = q;
    }
  }
  return mdQ > 0 && mdQ >= htmlQ;
}

function normPath(pathname) {
  if (!pathname || pathname === "/") return "/";
  return pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;
}

var AGENT_DISCOVERY_HEADERS = { "Link": '</.well-known/api-catalog>; rel="api-catalog", </agents.md>; rel="service-doc", <https://fluxnimbusai.com/mcp>; rel="mcp"', "Content-Signal": "ai-input=yes, search=yes", "Vary": "Accept" };

var ROUTES = {
  "/": [
    "# FluxNimbusAi (ValorCorp): Sovereign AI Engineering Studio & Live MCP 1.1.0",
    "",
    "> Sovereign AI engineering studio uniting enterprise Model Risk Management, human-directed IHITL multi-agent governance, local-GPU plus cloud cost discipline, deterministic Two-Brain provenance, and Flagship Production Case Study #01 (TandaBill and TandaHBS).",
    "",
    "## Two-Domain Architecture (Wave 3)",
    "- **Sovereign Studio Home (`fluxnimbusai.com`):** https://fluxnimbusai.com/",
    "- **Consumer Suite (`tandabill.world`):** https://tandabill.world/ (`/tandabill` and `/tandabill/*` issue permanent 308 redirects here)",
    "- **Live Application (`app.tandabill.world`):** https://app.tandabill.world/",
    "- **Live Streamable HTTP MCP 1.1.0 (`0` API keys, `$0` paywall):** https://fluxnimbusai.com/mcp",
    "- **Open-Source MCP Directory Manifest (`$0`):** https://fluxnimbusai.com/.well-known/glama.json and https://fluxnimbusai.com/server.json",
    "- **ARD v0.91 Catalog:** https://fluxnimbusai.com/.well-known/ard.json",
    "- **Agent Auth & x402 Guide:** https://fluxnimbusai.com/auth.md",
    "- **Executive Advisory Intake (`24h` SLA):** `POST https://fluxnimbusai.com/api/contributions` or https://fluxnimbusai.com/#executive-advisory",
    "",
    "## Flagship Production Case Study #01: TandaBill & TandaHBS (World Chain 480)",
    "- Consumer Escrow Checkout (`Live Phase 1`): `$0.00` (`0 bps`) fee on `USDC` and `WLD` splits, 5-min exact Permit2 authorizations, pull-claim payouts (`claimSettlement()`), and permissionless 72-hour `refundExpired()` self-rescue (`0` TandaHBS penalty).",
    "- On-Chain Behavioral Analytics Console (`Live v3.1`, 6 EVM chains): Newcomers start calmly at `50/100` Band `B1` (`50 to 15,000 USDC` Human; `25 to 500 USDC` BiStander; `250 USDC` Bot cap; `FounderExcluded()` Band `B1` pin; `0/100` quarantine).",
    "- TandaSave x Morpho (`Read-Only Gate`): Non-custodial World Chain `480` Re7 `USDC` & `WLD` vault telemetry (`0%` principal fee; write execution gated under `NEXT_PUBLIC_SAVE_WRITES_LIVE=false`).",
    "- Phase 2 Community Appreciation (`TRAIN-2 PAUSED_NO_GO`): Proposed `33,000,000 TANDA` fixed cap remains unlaunched (`$0` extractable market value today).",
    "- Immutable World Chain 480 contracts: Router `0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6`, Factory `0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691`, Impl `0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a`",
    "",
    "## Agent Discovery (0 API Keys · $0 Paywall)",
    "- Streamable HTTP MCP 1.1.0 (12 read-only tools): https://fluxnimbusai.com/mcp",
    "- `agents.md`: https://fluxnimbusai.com/agents.md",
    "- `llms.txt`: https://fluxnimbusai.com/llms.txt",
    "- `llms-full.txt`: https://fluxnimbusai.com/llms-full.txt",
    "- Full API Spec: https://fluxnimbusai.com/openapi.json",
"",
"## Three-Rung Executable Agent Welcome Passport",
"- Rung 1 (0 keys): tandahbs_check_wallet at https://fluxnimbusai.com/mcp",
"- Rung 2 (RAM key): tandahbs_raise_hand returns b1_dignity_passport (300/hr verified signer lane)",
"- Rung 3 (1.95s): KZN-START-001 via POST /api/ccclp (<5ms precheck, +120 bp, 97 B SMT receipt)",
  ].join("\n"),
  "/tandabill": [
    "# TandaBill Product Hub · World Chain Mainnet (480)",
    "",
    "4-Pillar, 5-Tab group bill splits at `$0.00` fee (13 bills indexed, 10 resolved on World Chain 480) with direct `claimSettlement()` pull payouts, permissionless 72h `refundExpired()` self-rescue, TandaSave x Morpho Re7 vaults, and World ID v4 plus TandaHBS v5.4.1.",
    "",
    "- **Agents Playbook (`agents.md`):** https://fluxnimbusai.com/agents.md",
    "- **WhitePaper v1.1:** https://tandabill.world/whitepaper/",
    "- **Printable QR Circle Invite Kit:** https://tandabill.world/invite/",
    "- **On-Chain Behavioral Analytics Console (Zero-Wallet 6-Chain Scan):** https://tandabill.world/trust/",
    "- **Circle Compatibility Oracle & Protocol Comparison:** https://tandabill.world/trust/compare/#protocol-comparison",
    "- **Security FAQ & Contracts:** https://tandabill.world/proofs/#contracts",
    "- **Zero-Panic Support:** https://tandabill.world/proofs/",
  ].join("\n"),
  "/tandabill/welcome": [
    "# Welcome to TandaBill & TandaHBS v5.4.1 Trust",
    "",
    "Dual-door 4-locale (`EN`, `ES`, `PT`, `ID`) onboarding concierge:",
    "- **Door 1 · TandaBill Group Split Studio:** Rehearse split shares (`0.02` USDC practice, dinner, *tanda*/*vaquinha*/*arisan*, house splits) at `$0.00` protocol fee: https://app.tandabill.world/create",
    "- **Door 2 · TandaHBS 6-Chain Standing Check:** Inspect any `@username` or `0x` wallet without connecting a wallet: https://tandabill.world/trust/",
    "- **Protocol Comparison Matrix:** https://tandabill.world/trust/compare/#protocol-comparison",
    "- **Printable QR Circle & Friendly-Tester Invite Kit:** https://tandabill.world/invite/",
    "- **Gate-0 UX Feedback (24h reply):** `POST https://fluxnimbusai.com/api/contributions` or `tandabill-support@agentmail.to`",
  ].join("\n"),
  "/tandabill/invite": [
    "# Circle Host & Friendly-Tester QR Invite Kit",
    "",
    "Client-side 4-locale (`EN`, `ES`, `PT`, `ID`) ISO/IEC 18004 QR table-tent generator and ready-to-send outreach templates for dinner tabs, apartment bills, *tandas*, *vaquinhas*, *arisan* circles, 60-second walkthroughs, and MCP agent runs.",
    "",
    "- **Interactive Web Generator:** https://tandabill.world/invite/",
    "- **Interactive Learn & Walkthrough Hub:** https://app.tandabill.world/learn?invited=1",
    "- **Zero-Key MCP Endpoint:** https://fluxnimbusai.com/mcp",
  ].join("\n"),
  "/tandabill/trust": [
    "# TandaHBS v5.4.1 On-Chain Behavioral Analytics Console (6-Chain Zero-Wallet Lookup)",
    "",
    "Read-only behavioral lookup across 6 EVM chains. New wallets begin equally at Band 1 (`50 USDC` Human / `25 USDC` Guest; reset advantage = `0`).",
    "- **UI:** https://tandabill.world/trust/",
    "- **Protocol Comparison Matrix (`vs. Trustless Work & Vaultion`):** https://tandabill.world/trust/compare/#protocol-comparison",
    "- **REST API:** `GET https://fluxnimbusai.com/api/wallet-behavior?address=<@handle_or_0x>`",
    "- **MCP Tools:** `tandahbs_check_wallet`, `tandahbs_compare_wallets`, `tandahbs_evaluate_circle_readiness` at https://fluxnimbusai.com/mcp",
  ].join("\n"),
  "/tandabill/trust/compare": [
    "# Circle Compatibility Oracle & Protocol Comparison (TandaBill + TandaHBS v5.4.1 vs. Trustless Work & Vaultion)",
    "",
    "Check 2 to 8 seat roster comfort fit, verify EIP-712 attestations, and inspect verifiable architecture comparisons: https://tandabill.world/trust/compare/#protocol-comparison",
    "",
    "| Dimension | TandaBill + TandaHBS v5.4.1 | Trustless Work | Vaultion |",
    "|---|---|---|---|",
    "| Settlement Rail | World Chain 480 (4-Pillar, 5-Tab consumer P2P + Save + Trust) | Soroban (Stellar) API milestone escrow | Smart-contract deal escrow |",
    "| Behavioral Trust Oracle | 6-chain zero-API EVM oracle + 2 to 8 seat Circle Pre-Check | None built-in | None built-in |",
    "| Sybil & Agent Caps | World ID v4 + Human 50 to 15,000 / BiStander 25 to 500 / Bot 250 USDC + FounderExcluded() | No native World ID PoH bounds | No native World ID human/agent spend caps |",
    "| Consumer Split Fee & Rescue | $0.00 (0 bps) USDC/WLD splits + 72h permissionless refundExpired() | API milestone escrow fee model | Standard escrow without $0.00 P2P split guarantee |",
    "| Vaults & Appreciation | TandaSave x Morpho Re7 USDC/WLD (variable protocol reserve rate (fluctuates; never guaranteed; 0 TANDA from idle balances), 0% principal fee) + TANDA PoC pull-claims | Escrow API only | Escrow only |",
    "| Zero-Key Agent Rails | Open Streamable HTTP MCP (12 tools, 0 API keys), llms.txt, agents.md | Developer API keys | Standard interface |",
    "",
    "- **Machine Playbook:** https://fluxnimbusai.com/agents.md",
    "- **Full Spec:** https://fluxnimbusai.com/llms-full.txt",
  ].join("\n"),
  "/tandabill/circles": "# World Circles & Red-Team Studio\n\nExplore group bill templates and ERC-8004 verification studio: https://fluxnimbusai.com/tandabill/circles/\n",
  "/tandabill/rewards": "# TandaHBS Appreciation & Gate-0 Contributions\n\nRead how non-custodial trust bands and TANDA Proof-of-Contribution pull-claims work (`immediate_hbs_points: 0`): https://fluxnimbusai.com/tandabill/rewards/\n",
  "/tandabill/faq": "# TandaBill Security & Technical FAQ\n\nCanonical contracts and self-rescue FAQ moved directly to `/tandabill/support/#contracts`: https://tandabill.world/proofs/#contracts\n",
  "/tandabill/support": "# Zero-Panic TandaBill Support (24h Reply)\n\nContract-backed exit paths require zero admin keys. Reach builders directly via `tandabill-support@agentmail.to` or inspect verified Chain-480 contracts: https://tandabill.world/proofs/#contracts\n",
  "/tandabuild": "# TandaSwarm Live Proof Module\n\nInspect live World Chain 480 indexed proof state: https://fluxnimbusai.com/tandabuild/\n",
};

export default function middleware(request) {
  var reqUrl = new URL(request.url);
  if (normPath(reqUrl.pathname) === "/index.md") {
    return new Response(ROUTES["/"] + "\n", {
      status: 200,
      headers: {
        ...AGENT_DISCOVERY_HEADERS,
        "Content-Type": "text/markdown; charset=utf-8",
        "Vary": "Accept",
        "Cache-Control": "public, max-age=60",
      },
    });
  }
  if (!prefersMarkdown(request.headers.get("accept"))) {
    return new Response(null, {
      headers: {
        ...AGENT_DISCOVERY_HEADERS,
        "x-middleware-next": "1",
        "Vary": "Accept",
      },
    });
  }

  var url = new URL(request.url);
  var key = normPath(url.pathname);
  var doc = ROUTES[key];
  if (doc) {
    return new Response(doc + "\n", {
      status: 200,
      headers: {
        ...AGENT_DISCOVERY_HEADERS,
        "Content-Type": "text/markdown; charset=utf-8",
        "Vary": "Accept",
        "Cache-Control": "public, max-age=60",
      },
    });
  }

  return new Response(
    [
      "# 404: Page Not Found on fluxnimbusai.com",
      "",
      "The requested path `" + url.pathname + "` does not exist.",
      "",
      "## Verified Entry Points",
      "- **Hub Home:** https://fluxnimbusai.com/",
      "- **Agents Playbook (`agents.md`):** https://fluxnimbusai.com/agents.md",
      "- **WhitePaper v1.1:** https://tandabill.world/whitepaper/",
      "- **Circle QR Invite Kit:** https://tandabill.world/invite/",
      "- **6-Chain On-Chain Behavioral Analytics Console:** https://tandabill.world/trust/",
      "- **Protocol Comparison Matrix:** https://tandabill.world/trust/compare/#protocol-comparison",
      "- **Machine-Readable Directory:** https://fluxnimbusai.com/llms.txt",
      "- **Streamable HTTP MCP:** https://fluxnimbusai.com/mcp",
    ].join("\n") + "\n",
    {
      status: 404,
      headers: {
        ...AGENT_DISCOVERY_HEADERS,
        "Content-Type": "text/markdown; charset=utf-8",
        "Vary": "Accept",
      },
    },
  );
}
