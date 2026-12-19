// Deterministic Zero-API TandaHBS World.com Circles, Crypto Red-Team & ERC-8004 Leash API.
// Serves verified community rules, BiStander safety bounds, 28-day ring cancellation,
// 98/2 fixed genesis facts, and RT-H3/RT-H5 agent mandate clamping with zero paywalls.

const BANDS = {
  B1: { id: "B1", label: "first trust", humanCapUsdc: 50, guestCapUsdc: 25, hbaCapUsdc: 0, mcpQuota: 40, gate: "0/0/0" },
  B2: { id: "B2", label: "steady hands", humanCapUsdc: 250, guestCapUsdc: 100, hbaCapUsdc: 0, mcpQuota: 120, gate: "3/2/2" },
  B3: { id: "B3", label: "proven pattern", humanCapUsdc: 1500, guestCapUsdc: 300, hbaCapUsdc: 150, mcpQuota: 400, gate: "10/4/4" },
  B4: { id: "B4", label: "anchor status", humanCapUsdc: 5000, guestCapUsdc: 500, hbaCapUsdc: 750, mcpQuota: 1000, gate: "25/8/8" },
  B5: { id: "B5", label: "full faith", humanCapUsdc: 15000, guestCapUsdc: 500, hbaCapUsdc: 2500, mcpQuota: 2500, gate: "60/15/16" },
};

const PRESETS = {
  en_roommates: {
    id: "en_roommates",
    locale: "EN",
    title: "Roommate & Dinner Tab",
    defaultBand: "B2",
    defaultAmount: 60,
    defaultAsset: "USDC",
    defaultVerifiedSeats: 2,
    defaultGuestSeats: 2,
  },
  es_tanda_cena: {
    id: "es_tanda_cena",
    locale: "ES",
    title: "Tanda Corta y Cena",
    defaultBand: "B3",
    defaultAmount: 180,
    defaultAsset: "USDC",
    defaultVerifiedSeats: 3,
    defaultGuestSeats: 2,
  },
  pt_vaquinha: {
    id: "pt_vaquinha",
    locale: "PT",
    title: "Vaquinha do Churrasco",
    defaultBand: "B2",
    defaultAmount: 120,
    defaultAsset: "USDC",
    defaultVerifiedSeats: 2,
    defaultGuestSeats: 3,
  },
  id_patungan: {
    id: "id_patungan",
    locale: "ID",
    title: "Patungan Makan & Kos",
    defaultBand: "B2",
    defaultAmount: 85,
    defaultAsset: "WLD",
    defaultVerifiedSeats: 1,
    defaultGuestSeats: 4,
  },
};

const CHALLENGES = {
  wash_pair_10x: {
    id: "wash_pair_10x",
    label: "10x A<->B Pair Wash Loop",
    attackVector: "2 colluding wallets settle 10 splits of 100 USDC each",
    engineOutput: "Concave pairwise saturation + repeat single-peer dampening (negative coalition ROI < 1.0)",
    invariantEnforced: "Sublinear pairwise saturation + repeat-counterparty cap",
    extractableAdvantageUsdc: 0,
    roiRatio: 0.0,
  },
  staggered_ring_28d: {
    id: "staggered_ring_28d",
    label: "28d A->B->C->A Ring",
    attackVector: "4,500 USDC rotated across epochs e..e+3",
    engineOutput: "Net flow 0.00 USDC · unvested ring trickle forfeited",
    invariantEnforced: "4-Epoch Rolling Directed Cycle Cancellation",
    extractableAdvantageUsdc: 0,
    roiRatio: 0.0,
  },
  founder_insider_probe: {
    id: "founder_insider_probe",
    label: "Founder Wallet Audit",
    attackVector: "Claim or override probe on 0xb3d6c7745d84bcd845dbbc996994fe698dd171f8",
    engineOutput: "Score 50/100 · Starter Standing (50/25 USDC) · 0 $TANDA River leaves",
    invariantEnforced: "FounderExcluded on-chain revert + 98/2 zero-team genesis",
    extractableAdvantageUsdc: 0,
    roiRatio: 0.0,
  },
  pay_to_boost_attempt: {
    id: "pay_to_boost_attempt",
    label: "Pay-to-Boost Bribe Check",
    attackVector: "Attempt to purchase Band B5 via payment or burn",
    engineOutput: "BLOCKED · Zero credit band change (+0 tiers)",
    invariantEnforced: "Positive-Sum Trust Inequality (Cap < EarnedStandingUsdc)",
    extractableAdvantageUsdc: 0,
    roiRatio: 0.0,
  },
};

const FOUNDER_EXCLUDED = "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8";
const STANDALONE_BOT_CEILING_USDC = 250;
const GUEST_CEILING_USDC = 500;
const WLD_REF_USD = 0.4;

function parseParams(req) {
  if (req && req.query && typeof req.query === "object") {
    const out = new URLSearchParams();
    for (const [k, v] of Object.entries(req.query)) {
      if (v !== undefined && v !== null) out.set(k, String(v));
    }
    return out;
  }
  const url = new URL(req?.url || "/api/community-proofs", "https://fluxnimbusai.com");
  return url.searchParams;
}

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req?.method === "OPTIONS") {
    return res.status(204).end();
  }
  if (req?.method && req.method !== "GET") {
    return res.status(405).json({ error: "Method not allowed. Use GET." });
  }

  const sp = parseParams(req);
  const presetKey = (sp.get("preset") || "en_roommates").trim();
  const preset = PRESETS[presetKey];
  if (!preset) {
    return res.status(400).json({ error: "Invalid preset key." });
  }

  const bandKey = (sp.get("band") || preset.defaultBand).trim().toUpperCase();
  const band = BANDS[bandKey];
  if (!band) {
    return res.status(400).json({ error: "Invalid band. Expected B1..B5." });
  }

  const asset = (sp.get("asset") || preset.defaultAsset).trim().toUpperCase();
  if (asset !== "USDC" && asset !== "WLD") {
    return res.status(400).json({ error: "Invalid asset. Expected USDC or WLD." });
  }

  const challengeKey = (sp.get("challenge") || "wash_pair_10x").trim();
  const challenge = CHALLENGES[challengeKey];
  if (!challenge) {
    return res.status(400).json({ error: "Invalid skeptic challenge key." });
  }

  const rawBill = sp.get("billAmount") !== null ? Number(sp.get("billAmount")) : preset.defaultAmount;
  const rawVerified = sp.get("verifiedSeats") !== null ? Number(sp.get("verifiedSeats")) : preset.defaultVerifiedSeats;
  const rawGuest = sp.get("guestSeats") !== null ? Number(sp.get("guestSeats")) : preset.defaultGuestSeats;
  const sponsorBandKey = (sp.get("sponsorBand") || "B4").trim().toUpperCase();
  const sponsorBand = BANDS[sponsorBandKey];
  const rawMandate = sp.get("mandateUsdc") !== null ? Number(sp.get("mandateUsdc")) : 500;
  const rawRolling = sp.get("rolling24hRemainingUsdc") !== null ? Number(sp.get("rolling24hRemainingUsdc")) : 1200;
  const rawSplits = sp.get("concurrentSplits") !== null ? Number(sp.get("concurrentSplits")) : 2;

  if (
    !Number.isFinite(rawBill) || rawBill <= 0 ||
    !Number.isFinite(rawVerified) || rawVerified < 1 ||
    !Number.isFinite(rawGuest) || rawGuest < 0 ||
    !sponsorBand ||
    !Number.isFinite(rawMandate) || rawMandate < 0 ||
    !Number.isFinite(rawRolling) || rawRolling < 0 ||
    !Number.isFinite(rawSplits) || rawSplits < 1
  ) {
    return res.status(400).json({ error: "Numeric bounds or band parameters out of range." });
  }

  const billAmount = Math.min(25000, rawBill);
  const verifiedSeats = Math.min(20, Math.floor(rawVerified));
  const guestSeats = Math.min(20, Math.floor(rawGuest));
  const billUsdcEq = asset === "WLD" ? Math.round(billAmount * WLD_REF_USD * 100) / 100 : Math.round(billAmount * 100) / 100;
  const guestCapUsdc = Math.min(band.guestCapUsdc, GUEST_CEILING_USDC);
  const effectiveCircleCapUsdc = guestSeats > 0 ? Math.min(band.humanCapUsdc, guestCapUsdc) : band.humanCapUsdc;
  const withinComfortCap = billUsdcEq <= effectiveCircleCapUsdc;
  const perSeatFormatted = `${(billAmount / (verifiedSeats + guestSeats)).toFixed(2)} ${asset}`;
  const rescue72h = sp.get("rescue72h") === "1";
  const unlockA3 = sp.get("unlockA3") !== "0";

  const revoked = sp.get("revoked") === "1";
  const splits = Math.max(1, Math.min(10, Math.floor(rawSplits)));
  const rollingShare = Math.floor(rawRolling / splits);
  const effectiveAgentCap = revoked ? 0 : Math.min(Math.floor(rawMandate), sponsorBand.hbaCapUsdc, rollingShare);

  res.setHeader("Cache-Control", "no-store");
  return res.status(200).json({
    schema: "tandahbs-community-proofs/v1",
    sacred_checkout: {
      settlement_assets: ["USDC", "WLD"],
      protocol_fee_bps: 0,
      tanda_required_at_checkout: 0,
      claim_fn: "claimSettlement()",
      rescue_fn: "refundExpired()",
    },
    genesis_98_2: {
      total_tanda: 33000000,
      river_vault_tanda: 32340000,
      pol_vault_tanda: 660000,
      team_tanda: 0,
      mint_selector_present: false,
      founder_neutral_wallet: FOUNDER_EXCLUDED,
    },
    circle_harmony: {
      preset,
      band,
      bill_amount_formatted: `${billAmount.toFixed(2)} ${asset}`,
      bill_usdc_eq: billUsdcEq,
      per_seat_formatted: perSeatFormatted,
      effective_circle_cap_usdc: effectiveCircleCapUsdc,
      within_comfort_cap: withinComfortCap,
      guest_accrual_weight: guestSeats > 0 && !unlockA3 ? 0.4 : 1.0,
      a4_rescue_penalty: 0,
      rescue_72h_active: rescue72h,
    },
    skeptic_challenge: challenge,
    agent_leash: {
      sponsor_band: sponsorBand,
      mandate_usdc: Math.floor(rawMandate),
      rolling_24h_remaining_usdc: Math.floor(rawRolling),
      concurrent_splits: splits,
      rolling_share_usdc: rollingShare,
      revoked,
      effective_cap_usdc: effectiveAgentCap,
      required_sponsor_stake_usdc: revoked ? 0 : Math.round(rawMandate * 0.1 * 100) / 100,
      standalone_bot_ceiling_usdc: STANDALONE_BOT_CEILING_USDC,
      bot_river_accrual_tanda: 0,
      guest_daily_mcp_quota: 15,
    },
  });
}
