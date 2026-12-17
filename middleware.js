export const config = {
  runtime: "edge",
  matcher: [
    "/((?!api/|assets/|well-known/|\\.well-known/|skills/|lib/|llms|agents\\.md|openapi\\.json|server\\.json|sitemap\\.xml|robots\\.txt|favicon\\.).*)",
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

var ROUTES = {
  "/": [
    "# FluxNimbusAi · TandaHBS v3.1 On-Chain Behavioral Analytics Console & TandaBill",
    "",
    "> Open, zero-paywall World Chain Mainnet (480) 4-Pillar / 5-Tab group bill escrow, non-custodial TandaSave x Morpho Re7 vaults, and 6-chain on-chain behavioral analytics console built in the open.",
    "",
    "## Open Front Doors",
    "- **Consumer App (`Home | Save | New | Learn | Profile`):** https://app.tandabill.world/",
    "- **Agents Playbook (`agents.md`):** https://fluxnimbusai.com/agents.md",
    "- **Dual-Door Welcome Studio (EN / ES / PT / ID):** https://fluxnimbusai.com/tandabill/welcome/",
    "- **Printable Circle QR & Friendly-Tester Invite Kit:** https://fluxnimbusai.com/tandabill/invite/",
    "- **Zero-Wallet 6-Chain Trust Lookup:** https://fluxnimbusai.com/tandabill/trust/",
    "- **Protocol Comparison Matrix (`vs. Trustless Work & Vaultion`):** https://fluxnimbusai.com/tandabill/trust/compare/#protocol-comparison",
    "- **Interactive Learn & Walkthrough Hub:** https://app.tandabill.world/learn?invited=1",
    "- **Zero-Panic 24h Support:** https://fluxnimbusai.com/tandabill/support/ (`support@fluxnimbusai.com`)",
    "",
    "## 4-Pillar Escrow, Vaults & Governance Guarantees",
    "- Protocol fee: `$0.00` (`0 bps`) on `USDC` & `WLD` splits (`New` tab)",
    "- Identity & Trust: World ID v4 uniqueness + TandaHBS v3.1 6-chain zero-API oracle (`50 to 15,000 USDC` Human; `25 to 500 USDC` BiStander; `250 USDC` Bot cap)",
    "- Per-bill isolated proxy escrow with 5-minute exact Permit2 approval, 1-hour safety hold, direct `claimSettlement()`, and permissionless 72-hour `refundExpired()` self-rescue (0 TandaHBS penalty)",
    "- TandaSave x Morpho (`Save` tab): Non-custodial World Chain 480 Re7 `USDC` & `WLD` vaults, live variable protocol APY honesty, `0%` principal fee, zero paid boosts",
    "- `$TANDA` TandaRiver (`Profile` tab): Proof-of-Contribution pull-claims, zero presale, zero paid boosts, `$0.00` split fee, no streaks",
    "- Immutable World Chain 480 contracts: Router `0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6`, Factory `0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691`, Impl `0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a`",
    "",
    "## Agent Discovery (0 API Keys · $0 Paywall)",
    "- Streamable HTTP MCP (8 tools): https://fluxnimbusai.com/mcp",
    "- `agents.md`: https://fluxnimbusai.com/agents.md",
    "- `llms.txt`: https://fluxnimbusai.com/llms.txt",
    "- `llms-full.txt`: https://fluxnimbusai.com/llms-full.txt",
    "- Full API Spec: https://fluxnimbusai.com/openapi.json",
  ].join("\n"),
  "/tandabill": [
    "# TandaBill Product Hub · World Chain Mainnet (480)",
    "",
    "4-Pillar, 5-Tab group bill splits at `$0.00` fee with direct `claimSettlement()` pull payouts, permissionless 72h `refundExpired()` self-rescue, TandaSave x Morpho Re7 vaults, and World ID v4 + TandaHBS v3.1.",
    "",
    "- **Agents Playbook (`agents.md`):** https://fluxnimbusai.com/agents.md",
    "- **Welcome Studio:** https://fluxnimbusai.com/tandabill/welcome/",
    "- **Printable QR Circle Invite Kit:** https://fluxnimbusai.com/tandabill/invite/",
    "- **On-Chain Behavioral Analytics Console (Zero-Wallet 6-Chain Scan):** https://fluxnimbusai.com/tandabill/trust/",
    "- **Circle Compatibility Oracle & Protocol Comparison:** https://fluxnimbusai.com/tandabill/trust/compare/#protocol-comparison",
    "- **Security FAQ & Contracts:** https://fluxnimbusai.com/tandabill/support/#contracts",
    "- **Zero-Panic Support:** https://fluxnimbusai.com/tandabill/support/",
  ].join("\n"),
  "/tandabill/welcome": [
    "# Welcome to TandaBill & TandaHBS v3.1 Trust",
    "",
    "Dual-door 4-locale (`EN`, `ES`, `PT`, `ID`) onboarding concierge:",
    "- **Door 1 · TandaBill Group Split Studio:** Rehearse split shares (`0.02` USDC practice, dinner, *tanda*/*vaquinha*/*arisan*, house splits) at `$0.00` protocol fee -> https://app.tandabill.world/create",
    "- **Door 2 · TandaHBS 6-Chain Standing Check:** Inspect any `@username` or `0x` wallet without connecting a wallet -> https://fluxnimbusai.com/tandabill/trust/",
    "- **Protocol Comparison Matrix:** https://fluxnimbusai.com/tandabill/trust/compare/#protocol-comparison",
    "- **Printable QR Circle & Friendly-Tester Invite Kit:** https://fluxnimbusai.com/tandabill/invite/",
    "- **Gate-0 UX Feedback (24h reply):** `POST https://fluxnimbusai.com/api/contributions` or `support@fluxnimbusai.com`",
  ].join("\n"),
  "/tandabill/invite": [
    "# Circle Host & Friendly-Tester QR Invite Kit",
    "",
    "Client-side 4-locale (`EN`, `ES`, `PT`, `ID`) ISO/IEC 18004 QR table-tent generator and ready-to-send outreach templates for dinner tabs, apartment bills, *tandas*, *vaquinhas*, *arisan* circles, 60-second walkthroughs, and MCP agent runs.",
    "",
    "- **Interactive Web Generator:** https://fluxnimbusai.com/tandabill/invite/",
    "- **Interactive Learn & Walkthrough Hub:** https://app.tandabill.world/learn?invited=1",
    "- **Zero-Key MCP Endpoint:** https://fluxnimbusai.com/mcp",
  ].join("\n"),
  "/tandabill/trust": [
    "# TandaHBS v3.1 On-Chain Behavioral Analytics Console (6-Chain Zero-Wallet Lookup)",
    "",
    "Read-only behavioral lookup across 6 EVM chains. New wallets begin equally at Band 1 (`50 USDC` Human / `25 USDC` Guest; reset advantage = `0`).",
    "- **UI:** https://fluxnimbusai.com/tandabill/trust/",
    "- **Protocol Comparison Matrix (`vs. Trustless Work & Vaultion`):** https://fluxnimbusai.com/tandabill/trust/compare/#protocol-comparison",
    "- **REST API:** `GET https://fluxnimbusai.com/api/wallet-behavior?address=<@handle_or_0x>`",
    "- **MCP Tools:** `tandahbs_check_wallet`, `tandahbs_compare_wallets`, `tandahbs_evaluate_circle_readiness` at https://fluxnimbusai.com/mcp",
  ].join("\n"),
  "/tandabill/trust/compare": [
    "# Circle Compatibility Oracle & Protocol Comparison (TandaBill + TandaHBS v3.1 vs. Trustless Work & Vaultion)",
    "",
    "Check 2 to 8 seat roster comfort fit, verify EIP-712 attestations, and inspect verifiable architecture comparisons: https://fluxnimbusai.com/tandabill/trust/compare/#protocol-comparison",
    "",
    "| Dimension | TandaBill + TandaHBS v3.1 | Trustless Work | Vaultion |",
    "|---|---|---|---|",
    "| Settlement Rail | World Chain 480 (4-Pillar, 5-Tab consumer P2P + Save + Trust) | Soroban (Stellar) API milestone escrow | Smart-contract deal escrow |",
    "| Behavioral Trust Oracle | 6-chain zero-API EVM oracle + 2 to 8 seat Circle Pre-Check | None built-in | None built-in |",
    "| Sybil & Agent Caps | World ID v4 + Human 50 to 15,000 / BiStander 25 to 500 / Bot 250 USDC + FounderExcluded() | No native World ID PoH bounds | No native World ID human/agent spend caps |",
    "| Consumer Split Fee & Rescue | $0.00 (0 bps) USDC/WLD splits + 72h permissionless refundExpired() | API milestone escrow fee model | Standard escrow without $0.00 P2P split guarantee |",
    "| Vaults & Appreciation | TandaSave x Morpho Re7 USDC/WLD (variable APY honesty, 0% principal fee) + $TANDA PoC pull-claims | Escrow API only | Escrow only |",
    "| Zero-Key Agent Rails | Open Streamable HTTP MCP (8 tools, 0 API keys), llms.txt, agents.md | Developer API keys | Standard interface |",
    "",
    "- **Machine Playbook:** https://fluxnimbusai.com/agents.md",
    "- **Full Spec:** https://fluxnimbusai.com/llms-full.txt",
  ].join("\n"),
  "/tandabill/circles": "# World Circles & Red-Team Studio\n\nExplore group bill templates and ERC-8004 verification studio: https://fluxnimbusai.com/tandabill/circles/\n",
  "/tandabill/rewards": "# TandaHBS Appreciation & Gate-0 Contributions\n\nRead how non-custodial trust bands and $TANDA Proof-of-Contribution pull-claims work (`immediate_hbs_points: 0`): https://fluxnimbusai.com/tandabill/rewards/\n",
  "/tandabill/faq": "# TandaBill Security & Technical FAQ\n\nCanonical contracts and self-rescue FAQ moved directly to `/tandabill/support/#contracts`: https://fluxnimbusai.com/tandabill/support/#contracts\n",
  "/tandabill/support": "# Zero-Panic TandaBill Support (24h Reply)\n\nContract-backed exit paths require zero admin keys. Reach builders directly via `support@fluxnimbusai.com` or inspect verified Chain-480 contracts: https://fluxnimbusai.com/tandabill/support/#contracts\n",
  "/tandabuild": "# TandaSwarm Live Proof Module\n\nInspect live World Chain 480 indexed proof state: https://fluxnimbusai.com/tandabuild/\n",
};

export default function middleware(request) {
  if (!prefersMarkdown(request.headers.get("accept"))) {
    return new Response(null, {
      headers: {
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
      "- **Welcome Studio:** https://fluxnimbusai.com/tandabill/welcome/",
      "- **Circle QR Invite Kit:** https://fluxnimbusai.com/tandabill/invite/",
      "- **6-Chain On-Chain Behavioral Analytics Console:** https://fluxnimbusai.com/tandabill/trust/",
      "- **Protocol Comparison Matrix:** https://fluxnimbusai.com/tandabill/trust/compare/#protocol-comparison",
      "- **Machine-Readable Directory:** https://fluxnimbusai.com/llms.txt",
      "- **Streamable HTTP MCP:** https://fluxnimbusai.com/mcp",
    ].join("\n") + "\n",
    {
      status: 404,
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Vary": "Accept",
      },
    },
  );
}
