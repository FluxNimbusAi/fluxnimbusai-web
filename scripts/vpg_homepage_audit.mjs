#!/usr/bin/env node
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FLUX_ROOT = path.resolve(__dirname, "..");

function readIfExists(absPath) {
  return existsSync(absPath) ? readFileSync(absPath, "utf8").replace(/\r\n/g, "\n") : null;
}

function hasHiddenImportantCss(cssOrHtml) {
  return /\[hidden\](?::not\(\[hidden=["']until-found["']\]\))?\s*\{\s*display\s*:\s*none\s*!important\s*;?\s*\}/i.test(cssOrHtml);
}

function hasDarkCtaInk(html, selector) {
  const esc = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const rule = html.match(new RegExp(`${esc}\\s*\\{([^}]*)\\}`, "i"));
  if (!rule) return false;
  if (/color:\s*#(?:090B10|070A10)/i.test(rule[1])) return true;
  return /color:\s*var\(--nl-cta-ink/i.test(rule[1]) && /--nl-cta-ink:\s*#(?:090B10|070A10)/i.test(html);
}

function hasMinHeightAtLeast(html, selector, minPx) {
  const esc = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const rule = html.match(new RegExp(`${esc}\\s*\\{([^}]*)\\}`, "i"));
  if (!rule) return false;
  const m = rule[1].match(/min-height:\s*(\d+)px/i);
  return Boolean(m && Number(m[1]) >= minPx);
}

function stripLayer3AndCode(html) {
  return html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<details\b[^>]*class="rc-verify"[\s\S]*?<\/details>/gi, " ")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ");
}

const INVISIBLE_CHAIN_RX = /\b(gas|gwei|nonce|seed phrase|rpc|smart[- ]contract|permit2|tandarouter|claimsettlement|refundexpired|hash(?:es)?|revert(?:ed)?|mvp)\b/gi;

function findInvisibleChainLeaks(text) {
  const hits = text.match(INVISIBLE_CHAIN_RX) || [];
  return [...new Set(hits.map((h) => h.toLowerCase()))];
}

function stripBaseLayer(css) {
  const layerAt = css.indexOf("@layer base");
  if (layerAt === -1) return css;
  const openAt = css.indexOf("{", layerAt);
  let depth = 0;
  for (let i = openAt; i < css.length; i++) {
    if (css[i] === "{") depth++;
    else if (css[i] === "}") {
      depth--;
      if (depth === 0) return css.slice(i + 1);
    }
  }
  return css;
}

export function auditBundle({ fluxFiles, tandabillWebsiteFiles = null, tandaMiniappFiles = null }) {
  const failures = [];
  const check = (cond, msg) => {
    if (!cond) failures.push(msg);
  };

  // --- 1. FluxNimbusAi Studio & TandaBill Hub (fluxnimbusai-web) ---
  check(fluxFiles["favicon.svg"] && fluxFiles["favicon.svg"].length > 0, "fluxnimbusai-web: missing favicon.svg");
  check(Boolean(fluxFiles["favicon.ico:exists"]), "fluxnimbusai-web: missing favicon.ico");

  const llms = fluxFiles["llms.txt"] || "";
  for (const needle of [
    "tandabill.world",
    "fluxnimbusai.com",
    "fluxnimbusai.com/mcp",
    "fluxnimbusai.com/auth.md",
    "app.tandabill.world",
    "tandabill.world/trust",
    "tandabill.world/whitepaper",
    "tandabill.world/proofs",
    "/tandabuild",
  ]) {
    check(llms.includes(needle), `llms.txt: missing curated endpoint ${needle}`);
  }
  const mdLinks = llms.match(/\[[^\]]+\]\(https?:\/\/[^)]+\)/g) || [];
  check(mdLinks.length >= 10, `llms.txt: expected >= 10 Markdown URL links, got ${mdLinks.length}`);

  const studioHtml = fluxFiles["index.html"] || "";
  check(studioHtml.includes("favicon.svg"), "fluxnimbusai-web/index.html: missing favicon.svg link");
  check(studioHtml.includes('class="skip-link"'), "fluxnimbusai-web/index.html: missing .skip-link");
  check(/:focus-visible/.test(studioHtml), "fluxnimbusai-web/index.html: missing :focus-visible outline rule");
  check(hasHiddenImportantCss(studioHtml), "fluxnimbusai-web/index.html: missing [hidden]{display:none!important}");
  check(studioHtml.includes('aria-current="page"'), "fluxnimbusai-web/index.html: missing aria-current=\"page\"");
  check(/\.counter\s*\{[^}]*min-width:\s*0/i.test(studioHtml), "fluxnimbusai-web/index.html: .counter missing min-width: 0");
  check(/\.counter\s+b\s*\{[^}]*white-space:\s*nowrap/i.test(studioHtml), "fluxnimbusai-web/index.html: .counter b missing white-space: nowrap");
  check(studioHtml.includes(".replaceChildren("), "fluxnimbusai-web/index.html: must use .replaceChildren() for telemetry DOM clear");
  check(!/\.innerHTML\s*=\s*['"]['"]/.test(studioHtml), "fluxnimbusai-web/index.html: banned .innerHTML='' clear found");
  check(hasDarkCtaInk(studioHtml, ".btn-explore"), "fluxnimbusai-web/index.html: .btn-explore must enforce #090B10 dark ink");
  check(hasMinHeightAtLeast(studioHtml, ".btn-explore", 48), "fluxnimbusai-web/index.html: .btn-explore must enforce >=48px primary CTA target");
  check(hasMinHeightAtLeast(studioHtml, ".concierge-cta", 48), "fluxnimbusai-web/index.html: .concierge-cta must enforce >=48px primary CTA target");
  check(!/href="\/tandabill\/faq\/|"\/tandabill\/faq\//.test(studioHtml), "fluxnimbusai-web/index.html: route Security FAQ directly to /tandabill/support/#contracts without /tandabill/faq/ 301 hops");
  {
    const l1Leaks = findInvisibleChainLeaks(stripLayer3AndCode(studioHtml));
    check(l1Leaks.length === 0, `fluxnimbusai-web/index.html: §4.1 Invisible-Chain/MVP leaks in Layer-1 copy (${l1Leaks.join(", ")})`);
    const ogDesc = (studioHtml.match(/<meta\s+property="og:description"\s+content="([^"]*)"/i) || [])[1] || "";
    const ogLeaks = findInvisibleChainLeaks(ogDesc);
    check(ogLeaks.length === 0, `fluxnimbusai-web/index.html: §4.1 Invisible-Chain/MVP leaks in og:description (${ogLeaks.join(", ")})`);
    const scriptCfg = (studioHtml.match(/var INTENTS = [\s\S]*?var FRIENDS = [\s\S]*?\n  \};/) || [])[0] || "";
    const cfgLeaks = findInvisibleChainLeaks(scriptCfg);
    check(cfgLeaks.length === 0, `fluxnimbusai-web/index.html: §4.1 Invisible-Chain/MVP leaks in INTENTS/FRIENDS (${cfgLeaks.join(", ")})`);
  }
  check(studioHtml.includes("Harley"), "fluxnimbusai-web/index.html: missing 6th agent Harley card");
  check(studioHtml.includes('data-testid="front-door-concierge"'), "fluxnimbusai-web/index.html: missing front-door-concierge section");
  check(studioHtml.includes('data-testid="swarm-friend-spotlight"'), "fluxnimbusai-web/index.html: missing swarm-friend-spotlight panel");
  for (const agent of ["flux", "nimbus", "harley", "aeye", "v3guru", "0m3n"]) {
    check(studioHtml.includes(`data-agent="${agent}"`), `fluxnimbusai-web/index.html: missing interactive card for ${agent}`);
  }
  check(studioHtml.includes('data-testid="studio-surface-map"'), "fluxnimbusai-web/index.html: missing studio-surface-map contained surfaces");
  check(studioHtml.includes("app.tandabill.world") && studioHtml.includes("/tandabill/") && studioHtml.includes("tandabill.world"), "fluxnimbusai-web/index.html: missing cross-door links");

  const hubHtml = fluxFiles["tandabill/index.html"] || "";
  check(hubHtml.includes("favicon.svg"), "fluxnimbusai-web/tandabill/index.html: missing favicon.svg");
  check(hasHiddenImportantCss(hubHtml), "fluxnimbusai-web/tandabill/index.html: missing [hidden]{display:none!important}");
  check(hubHtml.includes('class="skip-link"'), "fluxnimbusai-web/tandabill/index.html: missing .skip-link");
  check(hubHtml.includes('aria-label="Breadcrumbs"'), "fluxnimbusai-web/tandabill/index.html: missing semantic Breadcrumbs nav");
  check(hubHtml.includes('aria-current="page"'), "fluxnimbusai-web/tandabill/index.html: missing aria-current=\"page\"");
  check(hubHtml.includes("data-lang-link"), "fluxnimbusai-web/tandabill/index.html: missing data-lang-link ?lang= propagation");
  check(hasMinHeightAtLeast(hubHtml, ".pill", 48), "fluxnimbusai-web/tandabill/index.html: .pill must enforce >=48px primary CTA target");
  check(!/href="(?:\/tandabill\/)?faq\/|"\/tandabill\/faq\//.test(hubHtml), "fluxnimbusai-web/tandabill/index.html: route Security FAQ directly to support/#contracts without /tandabill/faq/ 301 hops");
  {
    const hubL1Leaks = findInvisibleChainLeaks(stripLayer3AndCode(hubHtml));
    check(hubL1Leaks.length === 0, `fluxnimbusai-web/tandabill/index.html: §4.1 Invisible-Chain/MVP leaks in Layer-1 copy (${hubL1Leaks.join(", ")})`);
    const hubI18n = (hubHtml.match(/var I18N = [\s\S]*?\n    \};/) || [])[0] || "";
    const hubI18nLeaks = findInvisibleChainLeaks(hubI18n);
    check(hubI18nLeaks.length === 0, `fluxnimbusai-web/tandabill/index.html: §4.1 Invisible-Chain/MVP leaks in 4-locale I18N (${hubI18nLeaks.join(", ")})`);
  }
  for (const loc of ["es:", "pt:", "id:"]) {
    check(hubHtml.includes(loc), `fluxnimbusai-web/tandabill/index.html: missing 4-locale I18N key ${loc}`);
  }
  for (const link of ["tandabill.world", "/v3-flagship/", "app.tandabill.world", "trust", "rewards", "support/#contracts", "support/", "/tandabuild"]) {
    check(hubHtml.includes(link), `fluxnimbusai-web/tandabill/index.html: missing door/subpage link ${link}`);
  }

    for (const sub of ["tandabill/trust/index.html", "tandabill/rewards/index.html", "tandabill/faq/index.html", "tandabill/support/index.html"]) {
    const html = fluxFiles[sub] || "";
    check(html.includes("favicon.svg"), `${sub}: missing favicon.svg`);
    check(hasHiddenImportantCss(html), `${sub}: missing [hidden]{display:none!important}`);
    check(html.includes('class="skip-link"'), `${sub}: missing .skip-link`);
    check(html.includes('aria-label="Breadcrumbs"'), `${sub}: missing semantic Breadcrumbs nav`);
    check(html.includes('aria-current="page"'), `${sub}: missing aria-current="page"`);
    check(/href="(?:\/tandabill\/|\.\.\/)/.test(html), `${sub}: missing return link to TandaBill Hub`);
  }
  // Rewards page HBS band logic (computeBandFrom) + simulator integrity: lock the band gates against regression.
  {
    const rewardsHtml = fluxFiles["tandabill/rewards/index.html"] || "";
    check(rewardsHtml.includes("settled >= 3 && peers >= 2"), "rewards/index.html: computeBandFrom B2 gate (settled>=3, peers>=2) missing");
    check(rewardsHtml.includes("settled >= 10 && peers >= 4"), "rewards/index.html: computeBandFrom B3 gate (settled>=10, peers>=4) missing");
    check(rewardsHtml.includes("settled >= 25 && peers >= 8"), "rewards/index.html: computeBandFrom B4 gate (settled>=25, peers>=8) missing");
    check(rewardsHtml.includes("settled >= 60 && peers >= 15"), "rewards/index.html: computeBandFrom B5 gate (settled>=60, peers>=15) missing");
    check(/id="sim-settlements"[^>]*\bmax="65"/.test(rewardsHtml), "rewards/index.html: sim-settlements slider max must be 65");
  }
  check((fluxFiles["tandabill/faq/index.html"] || "").includes("TandaBill Hub"), "tandabill/faq/index.html: missing standardized TandaBill Hub back label");
  const trustHtml = fluxFiles["tandabill/trust/index.html"] || "";
  check(/\.lang-btn\s*\{[^}]*min-height:\s*44px/i.test(trustHtml), "tandabill/trust/index.html: .lang-btn must enforce >=44px tap height");
  check(/\.chip-links\s+a\s*\{[^}]*min-height:\s*44px/i.test(trustHtml), "tandabill/trust/index.html: .chip-links a must enforce >=44px tap height");
  check(/footer\s+a\s*\{[^}]*min-height:\s*44px/i.test(trustHtml), "tandabill/trust/index.html: footer a must enforce >=44px tap height");
  check(!/Open \$TANDA Rewards[^<]*min-height:\s*36px/i.test(trustHtml), "tandabill/trust/index.html: Open $TANDA Rewards CTA must not clamp below 44px");

  const buildHtml = fluxFiles["tandabuild/index.html"] || "";
  const buildCss = fluxFiles["tandabuild/styles.css"] || "";
  const buildJs = fluxFiles["tandabuild/widget.js"] || "";
  check(buildHtml.includes("favicon.svg"), "tandabuild/index.html: missing favicon.svg");
  check(buildHtml.includes('class="skip-link"'), "tandabuild/index.html: missing .skip-link");
  check(buildHtml.includes('aria-label="Breadcrumbs"'), "tandabuild/index.html: missing Breadcrumbs nav");
  check(buildHtml.includes('aria-current="page"'), "tandabuild/index.html: missing aria-current=\"page\"");
  check(hasHiddenImportantCss(buildCss), "tandabuild/styles.css: missing [hidden]{display:none!important}");
  check(buildJs.includes("tandabuild-friends"), "tandabuild/widget.js: missing tandabuild-friends Swarm panel");
  for (const friendName of ["Flux", "Nimbus", "Harley", "0m3n", "Aeye", "V3Guru"]) {
    check(buildJs.includes(`"${friendName}"`), `tandabuild/widget.js: missing Swarm builder ${friendName}`);
  }

  // --- 2. Apex Consumer Site (tandabill-website) ---
  if (tandabillWebsiteFiles) {
    const twIndex = tandabillWebsiteFiles["index.html"] || "";
    const byteLen = Buffer.byteLength(twIndex, "utf8");
    check(byteLen < 76800, `tandabill-website/index.html: size ${byteLen} exceeds 76800 budget`);
    check(!/<script[^>]+src=/i.test(twIndex), "tandabill-website/index.html: external script banned");
    check(!/<iframe/i.test(twIndex), "tandabill-website/index.html: iframe banned");
    check(hasHiddenImportantCss(twIndex), "tandabill-website/index.html: missing [hidden]{display:none!important}");
    check(hasDarkCtaInk(twIndex, ".hc1"), "tandabill-website/index.html: .hc1 must use #090B10 dark ink");
    check(hasMinHeightAtLeast(twIndex, ".hc", 48), "tandabill-website/index.html: .hc must enforce >=48px primary CTA target");
    check(hasMinHeightAtLeast(twIndex, ".cta--pill", 48), "tandabill-website/index.html: .cta--pill must enforce >=48px primary CTA target");
    check(hasMinHeightAtLeast(twIndex, "#playground .pg-btn--go", 48), "tandabill-website/index.html: #playground .pg-btn--go must enforce >=48px primary CTA target");
    {
      const twL1Leaks = findInvisibleChainLeaks(stripLayer3AndCode(twIndex));
      check(twL1Leaks.length === 0, `tandabill-website/index.html: §4.1 Invisible-Chain/MVP leaks in Layer-1 copy (${twL1Leaks.join(", ")})`);
      const twLd = (twIndex.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/i) || [])[1] || "";
      const twLdLeaks = findInvisibleChainLeaks(twLd);
      check(twLdLeaks.length === 0, `tandabill-website/index.html: §4.1 Invisible-Chain/MVP leaks in JSON-LD (${twLdLeaks.join(", ")})`);
    }
    check(twIndex.includes('aria-controls="site-menu"'), "tandabill-website/index.html: nav button missing aria-controls=\"site-menu\"");
    check(twIndex.includes('popovertargetaction="toggle"'), "tandabill-website/index.html: nav button missing popovertargetaction=\"toggle\"");
    check(/:is\(:popover-open,\s*\\\.\:popover-open\)|:is\(:popover-open,\s*\.\:popover-open\)|:is\(:popover-open/.test(twIndex), "tandabill-website/index.html: missing :is(:popover-open,...) resilience CSS");
    check(twIndex.includes('data-testid="ecosystem-doors"'), "tandabill-website/index.html: missing ecosystem-doors directory");
    check(twIndex.includes('data-testid="doors-filter"'), "tandabill-website/index.html: missing doors-filter toggle bar");
    check(twIndex.includes("/v3-flagship/") && (twIndex.includes("fluxnimbusai.com/mcp") || twIndex.includes("fluxnimbusai.com/tandabill")) && twIndex.includes("app.tandabill.world"), "tandabill-website/index.html: missing cross-door links");

    const phTabsMatches = [...twIndex.matchAll(/<div class="ph-tabs">([\s\S]*?)<\/div>/g)];
    check(phTabsMatches.length === 3, `tandabill-website/index.html: expected 3 .ph-tabs mockups, got ${phTabsMatches.length}`);
    for (const [idx, m] of phTabsMatches.entries()) {
      for (const tabLabel of ["Home", "Save", "New", "Learn", "Profile"]) {
        check(m[1].includes(tabLabel), `tandabill-website/index.html: .ph-tabs[${idx}] missing ${tabLabel}`);
      }
    }

    const v3Html = tandabillWebsiteFiles["v3-flagship/index.html"] || "";
    const v3Css = tandabillWebsiteFiles["v3-flagship/styles.css"] || "";
    check(v3Html.includes('class="skip-link"'), "tandabill-website/v3-flagship/index.html: missing .skip-link");
    check(v3Html.includes('aria-label="Breadcrumbs"'), "tandabill-website/v3-flagship/index.html: missing Breadcrumbs nav");
    check(v3Html.includes('aria-current="page"'), "tandabill-website/v3-flagship/index.html: missing aria-current=\"page\"");
    check(v3Html.includes('href="/"') && v3Html.includes("fluxnimbusai.com"), "tandabill-website/v3-flagship/index.html: missing return links");
    check(hasHiddenImportantCss(v3Css), "tandabill-website/v3-flagship/styles.css: missing [hidden]{display:none!important}");
  }

  // --- 3. Product Mini App (tanda-miniapp) ---
  if (tandaMiniappFiles) {
    const gcss = tandaMiniappFiles["src/app/globals.css"] || "";
    const v3css = tandaMiniappFiles["src/styles/v3-tokens.css"] || "";
    check(/--background:\s*#090B10;/i.test(gcss) || /--(?:v3-canvas|background):\s*#070A10;/i.test(v3css + "\n" + gcss), "tanda-miniapp/globals.css: missing --background (#090B10 or #070A10)");
    const unlayeredCss = stripBaseLayer(gcss);
    check(/button\[data-cta\]\s*\{[\s\S]*?var\(--color-rose-500\)/m.test(unlayeredCss), "tanda-miniapp/globals.css: missing unlayered button[data-cta]");
    check(/a\[data-cta\](?:,\s*a\.bg-rose-500)?\s*\{[\s\S]*?color:\s*var\(--background\)/m.test(unlayeredCss), "tanda-miniapp/globals.css: missing unlayered a[data-cta] with var(--background)");
    check(/a\[data-btn-tone="sky"\]\s*\{[\s\S]*?color:\s*var\(--background\)/m.test(unlayeredCss), "tanda-miniapp/globals.css: missing unlayered a[data-btn-tone=\"sky\"]");

    for (const ctaFile of [
      "src/components/Home/Hero.tsx",
      "src/components/BillsDashboard/index.tsx",
    ]) {
      const code = tandaMiniappFiles[ctaFile] || "";
      check(code.includes("data-cta"), `${ctaFile}: missing data-cta`);
      check(code.includes("text-background"), `${ctaFile}: missing text-background ink token`);
      check(!/text-white/.test(code), `${ctaFile}: residual text-white found on dark-ink CTA file`);
    }
    const heroCode = tandaMiniappFiles["src/components/Home/Hero.tsx"] || "";
    const heroCtaSeg = heroCode.slice(Math.max(0, heroCode.indexOf('data-testid="empty-cta-create"') - 40), heroCode.indexOf('data-testid="empty-cta-create"') + 260);
    check(/min-h-\[(?:44|48)px\]/.test(heroCtaSeg), "Hero.tsx: empty-cta-create must enforce min-h-[44|48px] Fitts target");

    const pageLayout = tandaMiniappFiles["src/components/PageLayout/index.tsx"] || "";
    const pageFooter = tandaMiniappFiles["src/components/PageLayout/PageSignatureFooter.tsx"] || "";
    const hasInlineFooter = pageLayout.includes('data-testid="page-signature-footer"') && pageLayout.includes("~brought to you by") && pageLayout.includes("https://fluxnimbusai.com");
    const hasExtractedFooter = pageLayout.includes("PageSignatureFooter") && pageLayout.includes("~brought to you by") && pageFooter.includes("data-testid={testId}") && pageFooter.includes("https://fluxnimbusai.com");
    check(hasInlineFooter || hasExtractedFooter, "PageLayout/index.tsx: missing permanent ~brought to you by FluxNimbusAi.com signature footer");

    const hiw = tandaMiniappFiles["src/components/Home/HowItWorks.tsx"] || "";
    check(hiw.includes('data-testid="home-chapter-03"') && hiw.includes('data-testid="home-chapter-04"'), "HowItWorks.tsx: missing Obsidian Chapters 03 and 04 sections");
    check(!/text-white/.test(hiw), "HowItWorks.tsx: residual text-white found");

    const learnHub = tandaMiniappFiles["src/components/LearnHub/index.tsx"] || "";
    check(learnHub.includes('data-testid="learn-legal-links"') && learnHub.includes('href="/privacy"') && learnHub.includes('href="/terms"'), "LearnHub/index.tsx: missing learn-legal-links (/privacy, /terms)");
    check((tandaMiniappFiles["src/components/OpenInWorldApp/index.tsx"] || "").includes("data-cta"), "OpenInWorldApp/index.tsx: missing data-cta");
    check((tandaMiniappFiles["src/components/AdventureJourney/index.tsx"] || "").includes('data-btn-tone="sky"'), "AdventureJourney/index.tsx: missing data-btn-tone=\"sky\"");

    const showcase = tandaMiniappFiles["src/components/WalletTrustShowcase/index.tsx"] || "";
    check(showcase.includes("compactOnHome"), "WalletTrustShowcase/index.tsx: missing compactOnHome prop");
    check(showcase.includes('data-testid="showcase-deep-breakdown"'), "WalletTrustShowcase/index.tsx: missing expanded showcase-deep-breakdown section");

    const homeTsx = tandaMiniappFiles["src/app/page.tsx"] || "";
    check(!homeTsx.includes('data-testid="home-guided-doors"'), "tanda-miniapp/src/app/page.tsx: retired home-guided-doors STEP pills must stay absent");
    check(!homeTsx.includes('data-testid="home-door-row"') && !homeTsx.includes('data-testid="home-door-circles"'), "tanda-miniapp/src/app/page.tsx: retired home-door-row and Circles links must stay absent");
    check(!/<PillarStrip\b/.test(homeTsx), "tanda-miniapp/src/app/page.tsx: duplicate PillarStrip must stay unmounted (Crowns live in HomeHero)");
    const v3Home = tandaMiniappFiles["src/components/Home/V3HomeView.tsx"] || "";
    const isTbv3Home = homeTsx.includes("<V3HomeView") && homeTsx.includes("<AppTabShell");
    if (isTbv3Home) {
      check(homeTsx.includes("<HomeLive />") || homeTsx.includes("<HomeProofBar />") || v3Home.includes('testId="home-instruments-card"'), "tanda-miniapp/src/app/page.tsx: missing active-table/proof or TBv3.2 instruments launchpad slot");
      check(v3Home.includes('testId="home-tandahbs-crown"'), "tanda-miniapp/src/components/Home/V3HomeView.tsx: missing home-tandahbs-crown");
    } else {
      check(homeTsx.includes("<HomeLive />"), "tanda-miniapp/src/app/page.tsx: missing <HomeLive />");
      check(homeTsx.includes('data-testid="home-scroll-cue"'), "tanda-miniapp/src/app/page.tsx: missing single home-scroll-cue");
      const pHero = homeTsx.search(/<HomeHero\b/);
      const pTrust = homeTsx.search(/<(?:WalletTrustShowcase|LazyWalletTrustShowcase)\b/);
      const pCue = homeTsx.indexOf('data-testid="home-scroll-cue"');
      const pHiw = homeTsx.indexOf("<HowItWorks />");
      check(pHero > -1 && pTrust > pHero && pCue > pTrust && pHiw > pCue, "tanda-miniapp/src/app/page.tsx: mounted sections must follow Wave V-SIGNATURE order (HomeHero -> WalletTrustShowcase -> scroll cue -> HowItWorks)");
      check(/<(?:WalletTrustShowcase|LazyWalletTrustShowcase)[\s\S]*compactOnHome/.test(homeTsx), "tanda-miniapp/src/app/page.tsx: WalletTrustShowcase must pass compactOnHome");
    }

    const navTsx = tandaMiniappFiles["src/components/Navigation/index.tsx"] || "";
    for (const pfx of ['"/save"', '"/create"', '"/learn"', '"/profile"']) {
      const bare = pfx.slice(1, -1);
      check(navTsx.includes(`pathname.startsWith(${pfx})`) || navTsx.includes(`pathname === ${pfx}`) || navTsx.includes(`pathname.startsWith("${bare}/")`), `Navigation/index.tsx: tabFor missing route ${pfx}`);
    }
    for (const label of ['"Home"', '"Save"', '"New"', '"Learn"', '"Profile"']) {
      check(navTsx.includes(`label=${label}`), `Navigation/index.tsx: missing tab label ${label}`);
    }

    const tryRoute = tandaMiniappFiles["src/app/(protected)/try/route.ts"] || "";
    check(tryRoute.includes('url.pathname = "/learn"') && tryRoute.includes("308"), "try/route.ts: must 308-redirect to /learn preserving query params");

    const learnPage = tandaMiniappFiles["src/app/(protected)/learn/page.tsx"] || "";
    const isTbv3Learn = learnPage.includes("<AppTabShell") && learnPage.includes("<TryDinnerTableHero");
    const isLegacyLearn = learnPage.includes("<Page>") && learnPage.includes("<TopBar") && learnPage.includes('data-testid="navbar-brand-mark"') && learnPage.includes('data-testid="tab-learn"');
    check(isTbv3Learn || isLegacyLearn, "learn/page.tsx: must live inside contained AppTabShell or Page/TopBar shell");

    for (const legal of ["src/app/privacy/page.tsx", "src/app/terms/page.tsx"]) {
      const l = tandaMiniappFiles[legal] || "";
      check(l.includes('data-testid="legal-nav"') && l.includes('aria-current="page"') && l.includes('data-testid="legal-back-home"'), `${legal}: missing contained legal-nav`);
    }
  }

  // --- 4. GitHub Org Showroom (FluxNimbusAi) ---
  const orgReadme = fluxFiles["orgReadme"];
  if (orgReadme) {
    check(orgReadme.includes("Ecosystem Front Doors"), "FluxNimbusAi/README.md: missing Ecosystem Front Doors directory");
    for (const member of ["Flux", "Nimbus", "Harley", "Aeye"]) {
      check(orgReadme.includes(`**${member}**`), `FluxNimbusAi/README.md: missing Swarm Team row for ${member}`);
    }
    check(orgReadme.includes("**0m3n**") || orgReadme.includes("PAUSED_CLOUD_GUARD"), "FluxNimbusAi/README.md: missing 0m3n or PAUSED_CLOUD_GUARD note");
    check(orgReadme.includes("**CIC Guru**") || orgReadme.includes("**V3Guru**"), "FluxNimbusAi/README.md: missing Swarm Team row for CIC Guru / V3Guru");
  }

  for (const [sub, html] of Object.entries(fluxFiles)) {
    if (!sub.endsWith(".html") || !html) continue;
    check(
      !/\bHBR\s+(?:Ethics|Code of Ethics|Audit|Fairness Law)\b|(?:Ética|Etica|Etika)\s+HBR\b|\bsovereign HBR behavioral|\bconductuales HBR\b|\bsoberanos HBR\b|\bperilaku HBR\b/.test(html),
      `${sub}: use canonical TandaHBS Ethics branding instead of legacy HBR copy`,
    );
  }
  check(/nav\.doors\s*\{[^}]*flex-wrap:\s*wrap/i.test(studioHtml), "fluxnimbusai-web/index.html: nav.doors must wrap on mobile instead of clipping");
  check(/\.lang-bar\s*\{[^}]*flex-wrap:\s*wrap/i.test(trustHtml), "fluxnimbusai-web/tandabill/trust/index.html: .lang-bar must wrap on mobile instead of clipping");
  check(/\.breadcrumb\s+ol\s*\{[^}]*flex-wrap:\s*wrap/i.test(trustHtml), "fluxnimbusai-web/tandabill/trust/index.html: .breadcrumb ol must wrap on mobile instead of clipping");

  return failures;
}

function loadWorkspaceFixtures() {
  const orgReadmePath = path.resolve(FLUX_ROOT, "../FluxNimbusAi/README.md");
  const fluxFiles = {
    "favicon.svg": readIfExists(path.join(FLUX_ROOT, "favicon.svg")),
    "favicon.ico:exists": existsSync(path.join(FLUX_ROOT, "favicon.ico")),
    "llms.txt": readIfExists(path.join(FLUX_ROOT, "llms.txt")),
    "index.html": readIfExists(path.join(FLUX_ROOT, "index.html")),
    "tandabill/index.html": readIfExists(path.join(FLUX_ROOT, "tandabill/index.html")),
    "tandabill/trust/index.html": readIfExists(path.join(FLUX_ROOT, "tandabill/trust/index.html")),
    "tandabill/rewards/index.html": readIfExists(path.join(FLUX_ROOT, "tandabill/rewards/index.html")),
    "tandabill/faq/index.html": readIfExists(path.join(FLUX_ROOT, "tandabill/faq/index.html")),
    "tandabill/support/index.html": readIfExists(path.join(FLUX_ROOT, "tandabill/support/index.html")),
    "tandabuild/index.html": readIfExists(path.join(FLUX_ROOT, "tandabuild/index.html")),
    "tandabuild/styles.css": readIfExists(path.join(FLUX_ROOT, "tandabuild/styles.css")),
    "tandabuild/widget.js": readIfExists(path.join(FLUX_ROOT, "tandabuild/widget.js")),
    "orgReadme": readIfExists(orgReadmePath),
  };

  const twRoot = path.resolve(FLUX_ROOT, "../tandabill-website");
  const tandabillWebsiteFiles = existsSync(path.join(twRoot, "index.html"))
    ? {
        "index.html": readIfExists(path.join(twRoot, "index.html")),
        "v3-flagship/index.html": readIfExists(path.join(twRoot, "v3-flagship/index.html")),
        "v3-flagship/styles.css": readIfExists(path.join(twRoot, "v3-flagship/styles.css")),
      }
    : null;

  const tmRoot = path.resolve(FLUX_ROOT, "../tanda-miniapp");
  const tandaMiniappFiles = existsSync(path.join(tmRoot, "src/app/page.tsx"))
    ? {
        "src/app/globals.css": readIfExists(path.join(tmRoot, "src/app/globals.css")),
        "src/styles/v3-tokens.css": readIfExists(path.join(tmRoot, "src/styles/v3-tokens.css")),
        "src/components/Home/V3HomeView.tsx": readIfExists(path.join(tmRoot, "src/components/Home/V3HomeView.tsx")),
        "src/app/page.tsx": readIfExists(path.join(tmRoot, "src/app/page.tsx")),
        "src/app/(protected)/try/route.ts": readIfExists(path.join(tmRoot, "src/app/(protected)/try/route.ts")),
        "src/app/(protected)/learn/page.tsx": readIfExists(path.join(tmRoot, "src/app/(protected)/learn/page.tsx")),
        "src/app/privacy/page.tsx": readIfExists(path.join(tmRoot, "src/app/privacy/page.tsx")),
        "src/app/terms/page.tsx": readIfExists(path.join(tmRoot, "src/app/terms/page.tsx")),
        "src/components/PageLayout/index.tsx": readIfExists(path.join(tmRoot, "src/components/PageLayout/index.tsx")),
        "src/components/PageLayout/PageSignatureFooter.tsx": readIfExists(path.join(tmRoot, "src/components/PageLayout/PageSignatureFooter.tsx")),
        "src/components/LearnHub/index.tsx": readIfExists(path.join(tmRoot, "src/components/LearnHub/index.tsx")),
        "src/components/Navigation/index.tsx": readIfExists(path.join(tmRoot, "src/components/Navigation/index.tsx")),
        "src/components/Home/Hero.tsx": readIfExists(path.join(tmRoot, "src/components/Home/Hero.tsx")),
        "src/components/Home/HowItWorks.tsx": readIfExists(path.join(tmRoot, "src/components/Home/HowItWorks.tsx")),
        "src/components/BillsDashboard/index.tsx": readIfExists(path.join(tmRoot, "src/components/BillsDashboard/index.tsx")),
        "src/components/OpenInWorldApp/index.tsx": readIfExists(path.join(tmRoot, "src/components/OpenInWorldApp/index.tsx")),
        "src/components/AdventureJourney/index.tsx": readIfExists(path.join(tmRoot, "src/components/AdventureJourney/index.tsx")),
        "src/components/WalletTrustShowcase/index.tsx": readIfExists(path.join(tmRoot, "src/components/WalletTrustShowcase/index.tsx")),
      }
    : null;

  return { fluxFiles, tandabillWebsiteFiles, tandaMiniappFiles };
}

function runSelfTest(baseFixtures) {
  const clone = () => structuredClone(baseFixtures);

  // 1. Valid bundle must pass cleanly.
  assert.deepEqual(auditBundle(clone()), []);

  // 2. Mutation: break [hidden] CSS defense on rewards page.
  {
    const f = clone();
    f.fluxFiles["tandabill/rewards/index.html"] = f.fluxFiles["tandabill/rewards/index.html"].replace(/\[hidden\][^{]*\{[^}]*\}/gi, "");
    assert.ok(auditBundle(f).some((m) => m.includes("rewards/index.html: missing [hidden]")));
  }
  // 2b. Mutation: shift computeBandFrom B3 settled gate 10 -> 11 (must be caught).
  {
    const f = clone();
    f.fluxFiles["tandabill/rewards/index.html"] = f.fluxFiles["tandabill/rewards/index.html"].replace("settled >= 10 && peers >= 4", "settled >= 11 && peers >= 4");
    assert.ok(auditBundle(f).some((m) => m.includes("computeBandFrom B3 gate")));
  }
  // 2c. Mutation: lower sim-settlements slider max 65 -> 60 (must be caught).
  {
    const f = clone();
    f.fluxFiles["tandabill/rewards/index.html"] = f.fluxFiles["tandabill/rewards/index.html"].replace('min="0" max="65"', 'min="0" max="60"');
    assert.ok(auditBundle(f).some((m) => m.includes("sim-settlements slider max")));
  }

  // 3. Mutation: break .counter b nowrap in studio home.
  {
    const f = clone();
    f.fluxFiles["index.html"] = f.fluxFiles["index.html"].replace(/white-space:\s*nowrap/g, "white-space:normal");
    assert.ok(auditBundle(f).some((m) => m.includes(".counter b missing white-space: nowrap")));
  }

  // 4. Mutation: drop Wave-2 concierge and tandabuild interactive builders.
  {
    const f = clone();
    f.fluxFiles["index.html"] = f.fluxFiles["index.html"].replace('data-testid="front-door-concierge"', "");
    assert.ok(auditBundle(f).some((m) => m.includes("missing front-door-concierge")));
  }
  {
    const f = clone();
    f.fluxFiles["tandabuild/widget.js"] = f.fluxFiles["tandabuild/widget.js"].replace("tandabuild-friends", "");
    assert.ok(auditBundle(f).some((m) => m.includes("missing tandabuild-friends")));
  }

  if (baseFixtures.tandabillWebsiteFiles) {
    const f = clone();
    f.tandabillWebsiteFiles["index.html"] = f.tandabillWebsiteFiles["index.html"].replace("<span>Profile</span>", "");
    assert.ok(auditBundle(f).some((m) => m.includes(".ph-tabs[0] missing Profile")));
  }

  if (baseFixtures.tandaMiniappFiles) {
    // Mutation A: remove unlayered a[data-cta].
    {
      const f = clone();
      f.tandaMiniappFiles["src/app/globals.css"] = f.tandaMiniappFiles["src/app/globals.css"].replace(/a\[data-cta\][^{]*\{[^}]*\}/g, "");
      assert.ok(auditBundle(f).some((m) => m.includes("missing unlayered a[data-cta]")));
    }
    // Mutation B: break TBv3.1 crown or legacy Wave V-SIGNATURE order.
    {
      const f = clone();
      if (f.tandaMiniappFiles["src/app/page.tsx"].includes("<V3HomeView")) {
        f.tandaMiniappFiles["src/components/Home/V3HomeView.tsx"] = f.tandaMiniappFiles["src/components/Home/V3HomeView.tsx"].replace('testId="home-tandahbs-crown"', "");
        assert.ok(auditBundle(f).some((m) => m.includes("missing home-tandahbs-crown")));
      } else {
        f.tandaMiniappFiles["src/app/page.tsx"] = f.tandaMiniappFiles["src/app/page.tsx"].replace(/<(?:Lazy)?WalletTrustShowcase/, "<HowItWorks />\n        <WalletTrustShowcase");
        assert.ok(auditBundle(f).some((m) => m.includes("mounted sections must follow Wave V-SIGNATURE order")));
      }
    }
    // Mutation B2: remove PageLayout signature footer.
    {
      const f = clone();
      f.tandaMiniappFiles["src/components/PageLayout/index.tsx"] = f.tandaMiniappFiles["src/components/PageLayout/index.tsx"].replace('data-testid="page-signature-footer"', "").replace(/PageSignatureFooter/g, "");
      assert.ok(auditBundle(f).some((m) => m.includes("missing permanent ~brought to you by FluxNimbusAi.com signature footer")));
    }
    // Mutation C: strip /learn shell marker.
    {
      const f = clone();
      if (f.tandaMiniappFiles["src/app/(protected)/learn/page.tsx"].includes("<AppTabShell")) {
        f.tandaMiniappFiles["src/app/(protected)/learn/page.tsx"] = f.tandaMiniappFiles["src/app/(protected)/learn/page.tsx"].replace("<AppTabShell", "<div");
      } else {
        f.tandaMiniappFiles["src/app/(protected)/learn/page.tsx"] = f.tandaMiniappFiles["src/app/(protected)/learn/page.tsx"].replace('data-testid="tab-learn"', "");
      }
      assert.ok(auditBundle(f).some((m) => m.includes("learn/page.tsx: must live inside contained")));
    }
  }
  // 5. Mutation: legacy HBR Ethics copy must be caught.
  {
    const f = clone();
    f.fluxFiles["tandabill/index.html"] += "\n<!-- HBR Ethics regression -->";
    assert.ok(auditBundle(f).some((m) => m.includes("use canonical TandaHBS Ethics branding")));
  }
  // 6a. Mutation: §4.1 Invisible-Chain / MVP leak on studio home must be caught.
  {
    const f = clone();
    f.fluxFiles["index.html"] = f.fluxFiles["index.html"].replace("</main>", "<p>Permit2 MVP gas</p></main>");
    assert.ok(auditBundle(f).some((m) => m.includes("fluxnimbusai-web/index.html: §4.1 Invisible-Chain/MVP leaks in Layer-1 copy")));
  }
  // 6b. Mutation: §4.1 Invisible-Chain / MVP leak on Hub must be caught.
  {
    const f = clone();
    f.fluxFiles["tandabill/index.html"] = f.fluxFiles["tandabill/index.html"].replace("</main>", "<p>claimSettlement()</p></main>");
    assert.ok(auditBundle(f).some((m) => m.includes("fluxnimbusai-web/tandabill/index.html: §4.1 Invisible-Chain/MVP leaks in Layer-1 copy")));
  }
  // 7. Mutation: Fitts 48px primary CTA regression must be caught.
  {
    const f = clone();
    f.fluxFiles["index.html"] = f.fluxFiles["index.html"].replace(/(\.btn-explore\s*\{[^}]*min-height:\s*)48px/i, "$144px");
    assert.ok(auditBundle(f).some((m) => m.includes(".btn-explore must enforce >=48px")));
  }
  // 8. Mutation: /tandabill/faq/ 301 hop regression must be caught.
  {
    const f = clone();
    f.fluxFiles["index.html"] = f.fluxFiles["index.html"].replace("</main>", '<a href="/tandabill/faq/">FAQ</a></main>');
    assert.ok(auditBundle(f).some((m) => m.includes("without /tandabill/faq/ 301 hops")));
  }

  console.log("VPG HOMEPAGE AUDIT SELF-TEST GREEN (all negative mutations caught)");
}

const fixtures = loadWorkspaceFixtures();
if (process.argv.includes("--self-test")) {
  runSelfTest(fixtures);
}

const issues = auditBundle(fixtures);
if (issues.length > 0) {
  console.error("VPG HOMEPAGE AUDIT FAILED:");
  for (const issue of issues) console.error(" - " + issue);
  process.exit(1);
}

console.log(
  `VPG HOMEPAGE AUDIT GREEN (fluxnimbusai-web: ON, tandabill-website: ${fixtures.tandabillWebsiteFiles ? "ON" : "SKIPPED"}, tanda-miniapp: ${fixtures.tandaMiniappFiles ? "ON" : "SKIPPED"})`,
);
