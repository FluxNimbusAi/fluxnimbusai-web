export const config = {
  runtime: "edge",
  matcher: [
    "/((?!api/|assets/|well-known/|\\.well-known/|skills/|lib/|llms|openapi\\.json|server\\.json|sitemap\\.xml|robots\\.txt|favicon\\.).*)",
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
    "# FluxNimbusAi · TandaHBS Wallet Trust Bureau & TandaBill",
    "",
    "> Zero-paywall World Chain Mainnet (480) group bill escrow and 6-chain behavioral wallet trust bureau built in the open.",
    "",
    "## Open Front Doors",
    "- **Consumer Mini App:** https://app.tandabill.world/welcome",
    "- **Dual-Door Welcome Studio (EN / ES / PT / ID):** https://fluxnimbusai.com/tandabill/welcome/",
    "- **Printable Circle QR & Friendly-Tester Invite Kit:** https://fluxnimbusai.com/tandabill/invite/",
    "- **Zero-Wallet 6-Chain Trust Lookup:** https://fluxnimbusai.com/tandabill/trust/",
    "- **60-Second Interactive Walkthrough:** https://app.tandabill.world/try?invited=1",
    "- **Zero-Panic 24h Support:** https://fluxnimbusai.com/tandabill/support/ (`support@fluxnimbusai.com`)",
    "",
    "## Escrow & Governance Guarantees",
    "- Live MVP protocol fee: `$0.00` (`0 bps`) · Tokens: `USDC` & `WLD`",
    "- Per-bill isolated proxy escrow with 5-minute exact Permit2 approval, 1-hour safety hold, direct `claimSettlement()`, and permissionless 72-hour `refundExpired()` self-rescue (0 TandaHBS penalty)",
    "- Immutable World Chain 480 contracts: Router `0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6`, Factory `0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691`, Impl `0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a`",
    "",
    "## Agent Discovery (0 API Keys · $0 Paywall)",
    "- Streamable HTTP MCP: https://fluxnimbusai.com/mcp",
    "- `llms.txt`: https://fluxnimbusai.com/llms.txt",
    "- Full API Spec: https://fluxnimbusai.com/openapi.json",
  ].join("\n"),
  "/tandabill": [
    "# TandaBill Product Hub · World Chain Mainnet (480)",
    "",
    "Split group bills at `$0.00` fee with direct `claimSettlement()` pull payouts and permissionless 72h `refundExpired()` self-rescue.",
    "",
    "- **Welcome Studio:** https://fluxnimbusai.com/tandabill/welcome/",
    "- **Printable QR Circle Invite Kit:** https://fluxnimbusai.com/tandabill/invite/",
    "- **Trust Bureau (Zero-Wallet 6-Chain Scan):** https://fluxnimbusai.com/tandabill/trust/",
    "- **Circle Compatibility Oracle:** https://fluxnimbusai.com/tandabill/trust/compare/",
    "- **Security FAQ:** https://fluxnimbusai.com/tandabill/faq/",
    "- **Zero-Panic Support:** https://fluxnimbusai.com/tandabill/support/",
  ].join("\n"),
  "/tandabill/welcome": [
    "# Welcome to TandaBill & TandaHBS Trust",
    "",
    "Dual-door 4-locale (`EN`, `ES`, `PT`, `ID`) onboarding concierge:",
    "- **Door 1 · TandaBill Group Split Studio:** Rehearse split shares (`0.02` USDC practice, dinner, *tanda*/*vaquinha*/*arisan*, house splits) at `$0.00` protocol fee -> https://app.tandabill.world/create",
    "- **Door 2 · TandaHBS 6-Chain Standing Check:** Inspect any `@username` or `0x` wallet without connecting a wallet -> https://fluxnimbusai.com/tandabill/trust/",
    "- **Printable QR Circle & Friendly-Tester Invite Kit:** https://fluxnimbusai.com/tandabill/invite/",
    "- **Gate-0 UX Feedback (24h reply):** `POST https://fluxnimbusai.com/api/contributions` or `support@fluxnimbusai.com`",
  ].join("\n"),
  "/tandabill/invite": [
    "# Circle Host & Friendly-Tester QR Invite Kit",
    "",
    "Client-side 4-locale (`EN`, `ES`, `PT`, `ID`) ISO/IEC 18004 QR table-tent generator and ready-to-send outreach templates for dinner tabs, apartment bills, *tandas*, *vaquinhas*, *arisan* circles, 60-second walkthroughs, and MCP agent runs.",
    "",
    "- **Interactive Web Generator:** https://fluxnimbusai.com/tandabill/invite/",
    "- **Personalized App Welcome:** https://app.tandabill.world/welcome",
    "- **60s Zero-Wallet Walkthrough:** https://app.tandabill.world/try?invited=1",
    "- **Zero-Key MCP Endpoint:** https://fluxnimbusai.com/mcp",
  ].join("\n"),
  "/tandabill/trust": [
    "# TandaHBS Wallet Trust Bureau (6-Chain Zero-Wallet Lookup)",
    "",
    "Read-only behavioral lookup across 6 EVM chains. New wallets begin equally at Band 1 (`50 USDC` Human / `25 USDC` Guest; reset advantage = `0`).",
    "- **UI:** https://fluxnimbusai.com/tandabill/trust/",
    "- **REST API:** `GET https://fluxnimbusai.com/api/wallet-behavior?address=<@handle_or_0x>`",
    "- **MCP Tools:** `tandahbs_check_wallet`, `tandahbs_compare_wallets` at https://fluxnimbusai.com/mcp",
  ].join("\n"),
  "/tandabill/trust/compare": "# Circle Compatibility Oracle\n\nCheck multi-seat roster comfort fit and verify EIP-712 attestations: https://fluxnimbusai.com/tandabill/trust/compare/\n",
  "/tandabill/circles": "# World Circles & Red-Team Studio\n\nExplore group bill templates and ERC-8004 verification studio: https://fluxnimbusai.com/tandabill/circles/\n",
  "/tandabill/rewards": "# TandaHBS Appreciation & Gate-0 Contributions\n\nRead how non-custodial trust bands work and submit verified community improvements (`immediate_hbs_points: 0`): https://fluxnimbusai.com/tandabill/rewards/\n",
  "/tandabill/faq": "# TandaBill Security & Technical FAQ\n\nNon-custodial Chain-480 proxy architecture, 5-minute Permit2 bounds, `claimSettlement()`, and `refundExpired()`: https://fluxnimbusai.com/tandabill/faq/\n",
  "/tandabill/support": "# Zero-Panic TandaBill Support (24h Reply)\n\nContract-backed exit paths require zero admin keys. Reach builders directly via `support@fluxnimbusai.com` or open a tracked Gate-0 ticket: https://fluxnimbusai.com/tandabill/support/\n",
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
      "# 404 — Page Not Found on fluxnimbusai.com",
      "",
      "The requested path `" + url.pathname + "` does not exist.",
      "",
      "## Verified Entry Points",
      "- **Hub Home:** https://fluxnimbusai.com/",
      "- **Welcome Studio:** https://fluxnimbusai.com/tandabill/welcome/",
      "- **Circle QR Invite Kit:** https://fluxnimbusai.com/tandabill/invite/",
      "- **6-Chain Trust Bureau:** https://fluxnimbusai.com/tandabill/trust/",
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
