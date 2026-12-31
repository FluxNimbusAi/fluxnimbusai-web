// x402 payment firewall starter (Node 18+, zero deps)
export const V364_PINS = Object.freeze({
  plugin_tgz_sha256: "8a481c7713909736007259d6dcd07b770454fb671eccb3770e0a1436b016934d",
  langgraph_tgz_sha256: "7bfa4603801d12aed9339a3118db54e07b3f944d3612754fddad40fa2cb9d0c4"
});

export function computeVoiceWeightBps(scoreBp) {
  if (!Number.isFinite(scoreBp)) return 0;
  if (scoreBp <= 2500) return 0;
  if (scoreBp >= 6000) return 10000;
  return Math.floor(((scoreBp - 2500) ** 2 * 10000) / 12250000);
}

export function verifyInnerEip712Expiry(message, envelope, nowSec = Math.floor(Date.now() / 1000)) {
  if (!Number.isFinite(Number(message?.exp))) return false;
  if (Number(message.exp) <= nowSec) return false;
  return true;
}

export async function evaluateX402Firewall(target, opts = {}) {
  const mcpUrl = opts.mcpUrl || "https://fluxnimbusai.com/mcp";
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const body = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "tandahbs_check_wallet", arguments: { address: target } }
  });
  let sc = {};
  try {
    const resp = await fetchFn(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body
    });
    const json = await resp.json();
    sc = json?.result?.structuredContent || {};
  } catch (err) {
    // fail closed on network/parse errors
  }

  const verifiedFloorBp = Number.isInteger(sc.ccclp_voice?.verified_floor_bp)
    ? sc.ccclp_voice.verified_floor_bp
    : (Number.isInteger(sc.verified_floor_bp) ? sc.verified_floor_bp : 0);

  const voiceWeightBps = Number.isInteger(sc.ccclp_voice?.voice_weight_bps)
    ? sc.ccclp_voice.voice_weight_bps
    : computeVoiceWeightBps(verifiedFloorBp);

  const behavioralTag = sc.ccclp_voice?.behavioral_tag || "NORMAL_IDEATION";
  const maliceFlags = Number(sc.ccclp_voice?.historical_malice_flags || 0);
  const redeemOwed = Number(sc.ccclp_voice?.redemption_units_owed || 0);
  const probeLlr = Number(sc.ccclp_voice?.probe_llr || 0);
  const noiseCusum = Number(sc.ccclp_voice?.noise_cusum || 0);

  const slashed = maliceFlags > 0 || behavioralTag === "SLASHED_MALICIOUS_HARM";
  const concern = !slashed && behavioralTag === "CONCERN_PROBING_WATCH";
  const blocked = Boolean(sc.quarantined || sc.degraded || slashed || verifiedFloorBp <= 2500);
  const baseCap = Number(sc.ccclp_voice?.max_safe_escrow_usdc ?? sc.effective_cap_usdc ?? 0);
  const maxSafeEscrowUsdc = blocked ? 0 : (concern && sc.ccclp_voice?.concern_cap_halved !== true ? Number((baseCap * 0.5).toFixed(2)) : baseCap);

  const now = Math.floor(Date.now() / 1000);
  const replay_selftest_fail_closed = verifyInnerEip712Expiry(
    { exp: now - 300 },
    { expiresAt: now + 3600 },
    now
  ) === false;

  return {
    target,
    verified_floor_bp: verifiedFloorBp,
    voice_weight_bps: voiceWeightBps,
    behavioral_tag: behavioralTag,
    historical_malice_flags: maliceFlags,
    redemption_units_owed: redeemOwed,
    probe_llr: probeLlr,
    noise_cusum: noiseCusum,
    concern_cap_halved: concern,
    max_safe_escrow_usdc: maxSafeEscrowUsdc,
    allow_x402_spend: maxSafeEscrowUsdc > 0 && replay_selftest_fail_closed,
    muted_zero_cap: blocked,
    v364_pins: V364_PINS,
    replay_selftest_fail_closed
  };
}

export async function emitCcclpReceiptHook(verdict, opts = {}) {
  const hookUrl = opts.hookUrl || "https://fluxnimbusai.com/api/contributions?sandbox=1";
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const payload = {
    category: "code-security",
    handle: "x402-firewall",
    reply_email: "firewall@sink.invalid",
    title: "x402 firewall verdict check",
    summary: "Automated zero-PII CCCLP x402 payment firewall verdict check.",
    evidence: "https://fluxnimbusai.com/starter/x402-payment-firewall.mjs"
  };
  try {
    const resp = await fetchFn(hookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await resp.json().catch(() => null);
    return {
      ok: resp.ok,
      status: resp.status,
      receipt_sha256: data?.receipt?.receipt_sha256 || null
    };
  } catch (err) {
    return { ok: false, status: 0, receipt_sha256: null };
  }
}

import { pathToFileURL } from "node:url";

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const target = process.argv[2] || "vitalik.eth";
  const out = await evaluateX402Firewall(target);
  console.log(JSON.stringify(out, null, 2));
  if (process.argv.includes("--emit-receipt")) {
    const receipt = await emitCcclpReceiptHook(out);
    console.log(JSON.stringify(receipt, null, 2));
  }
}
