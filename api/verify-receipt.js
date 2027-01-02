import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { createHash, timingSafeEqual, randomBytes } from "node:crypto";
/**
 * POST /api/verify-receipt
 * Stateless + nonce-guarded 7-step EIP-712 TrustAttestationV2 verifier.
 *
 * Missing attestation returns HTTP 401 (auth-required, recoverable=true).
 * Forged QUARANTINED payloads, untrusted issuers, replayed nonces, and 301s
 * expired Sponsor Lease Delegation envelopes reject fail-closed.
 */

import { Wallet, keccak256, AbiCoder, concat, getCreate2Address, getBytes } from "ethers";
import { applyAllowlistedCors, inspectWalletBehavior, isQuarantinedAddress } from "./wallet-behavior.js";
import { getMcpFunnelCounters } from "./mcp.js";
import { readStage1PulseStats } from "./contributions.js";
import { verifyTrustAttestation } from "./trust-circle.js";
import { CHAIN_ID_WORLD,
  DEFAULT_VERIFYING_CONTRACT,
  EPOCH1_ATTESTER_ADDRESS,
  FLUX_STANDBY_ISSUER_ADDRESS,
  MAX_LEASE_TTL_SECONDS,
  NIMBUS_PRIMARY_ISSUER_ADDRESS,
  createTrustGuard,
  VERIFIER_MCP_URL,
  ERR_COUNTERPARTY_UNVERIFIED,
  COUNTERPARTY_RECOVERY_HINT,
  SUPPORTED_X402_COMMERCIAL_ASSETS,
  buildDualChainX402Quote,
  buildX402V2ResourceQuote,
  buildTandaHbsChallengeHeader,
  encodeX402V2Header,
  X_TANDAHBS_CHALLENGE_HEADER,
  buildX402BazaarTrustCheckChallenge
} from "../lib/trust_guard.js";
import { reserveCtslpSlice, releaseCtslpSlice, isLeaseRevoked, markLeaseRevoked, createUpstashKvEval, createUpstashKvCmd, hasUpstashKvEnv } from "../lib/ctslp_ledger.js";
import { getActiveStateDriver, hasStatefulLedgerEnv, hasSignedJwsBlobEnv, createDualStateCmd, createDualStateEval, listRevocationsJws, listActiveHeartbeatAgentsJws, listRecentHeartbeatAgentsJws, signStateJws, resolveSigningSecret } from "../lib/dual_driver_state.js";
import { SUPPORTED_CAIP2_NETWORKS, handleRevokeMandate, isMandateRevoked, verifyAndReleaseX402Lease, sumOgZapDueWei } from "../lib/x402_settlement_verifier.js";


export function signCovenantRpContext(signingKeyHex, ttlSec = 300) {
  const keyHex = String(signingKeyHex || "").trim().replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(keyHex)) throw new Error("ERR_INVALID_SIGNING_KEY");
  
  const htf = (b) => {
    const h = BigInt(keccak256(b)) >> 8n;
    return Buffer.from(h.toString(16).padStart(64, "0"), "hex");
  };
  
  const nonceBytes = htf(randomBytes(32));
  const createdAt = Math.floor(Date.now() / 1000);
  const expiresAt = createdAt + ttlSec;
  const actionBytes = htf(Buffer.from(COVENANT_ACTION_ID, "utf8"));
  
  const msg = Buffer.alloc(81);
  msg[0] = 1;
  nonceBytes.copy(msg, 1);
  msg.writeBigUInt64BE(BigInt(createdAt), 33);
  msg.writeBigUInt64BE(BigInt(expiresAt), 41);
  actionBytes.copy(msg, 49);
  
  const signature = new Wallet("0x" + keyHex).signMessageSync(msg);
  
  return {
    rp_id: COVENANT_RP_ID,
    nonce: "0x" + nonceBytes.toString("hex"),
    created_at: createdAt,
    expires_at: expiresAt,
    signature
  };
}

function buildCovenantStageHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tanda OG Covenant Proof Stager</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { background: #070A10; color: #E8E8E8; font-family: system-ui, sans-serif; min-height: 100vh; display: flex; flex-direction: column; align-items: center; padding: 2rem 1rem; }
h1 { font-size: 1.5rem; margin-bottom: 1rem; color: #FFFFFF; }
.card { background: #0D1117; border: 1px solid #1E2A3A; border-radius: 12px; padding: 2rem; max-width: 480px; width: 100%; }
.btn { display: block; width: 100%; min-height: 48px; margin-top: 1rem; background: #0A3D2A; color: #FFFFFF; border: none; border-radius: 8px; font-size: 1rem; font-weight: 600; cursor: pointer; text-decoration: none; text-align: center; line-height: 48px; }
.btn:hover { background: #0D5A3A; }
.status { margin-top: 1rem; padding: 1rem; background: #0D1117; border: 1px solid #1E2A3A; border-radius: 8px; font-family: monospace; font-size: 0.75rem; word-break: break-all; min-height: 60px; }
.qr-box { background: #FFFFFF; padding: 1rem; border-radius: 8px; margin-top: 1rem; display: inline-block; }
</style>
<script src="/assets/idkit.global.js"></script>
</head>
<body>
<h1>Tanda OG Covenant Proof Stager</h1>
<div class="card">
<a class="btn" id="world-app-deeplink" href="#initializing" style="text-decoration:none;text-align:center;line-height:48px;pointer-events:none;opacity:0.55" aria-disabled="true">Approve in World App (1-Tap)</a>
<div class="status" id="status-readout">Initializing signed World ID bridge session...</div>
<div class="qr-box" id="worldid-qr-box"></div>
</div>
<script>
function qrSvg(t,m){m=m||3;var E=new Uint8Array(512),L=new Uint8Array(256),x=1,i,j,r,c;for(i=0;i<255;i++){E[i]=x;L[x]=i;x<<=1;if(x&256)x^=285}for(i=255;i<512;i++)E[i]=E[i-255];function gm(a,b){return a&&b?E[L[a]+L[b]]:0}function rs(d,ec){var g=[1],k,nx,p;for(i=0;i<ec;i++){nx=Array(g.length+1).fill(0);for(j=0;j<g.length;j++){nx[j+1]^=g[j];nx[j]^=gm(g[j],E[i])}g=nx}var tp=g.slice(0,ec).reverse(),rs2=Array(ec).fill(0);for(k=0;k<d.length;k++){var f=d[k]^rs2.shift();rs2.push(0);if(f)for(i=0;i<ec;i++)rs2[i]^=gm(f,tp[i])}return rs2}var by=Array.from(new TextEncoder().encode(t)),EC={1:7,2:10,3:15,4:20,5:26,6:18,7:20,8:24},DC={1:19,2:34,3:55,4:80,5:108,6:136,7:156,8:194},BC={1:17,2:32,3:53,4:78,5:106,6:134,7:154,8:192},BL={1:1,2:1,3:1,4:1,5:1,6:2,7:2,8:2};var v=[1,2,3,4,5,6,7,8].find(function(k){return by.length<=BC[k]});if(!v)return{d:"",size:21};var bt=[];function pb(val,n){for(i=n-1;i>=0;i-=1)bt.push((val>>i)&1)}pb(4,4);pb(by.length,8);by.forEach(function(b){pb(b,8)});pb(0,Math.min(4,DC[v]*8-bt.length));while(bt.length%8)bt.push(0);var cw=[];for(i=0;i<bt.length;i+=8){x=0;for(j=0;j<8;j++)x=(x<<1)|bt[i+j];cw.push(x)}var pd=[236,17];while(cw.length<DC[v])cw.push(pd[(cw.length-bt.length/8)%2]);var all,n=4*v+17;if(BL[v]===2){var h=DC[v]/2,b0=cw.slice(0,h),b1=cw.slice(h,DC[v]),e0=rs(b0,EC[v]),e1=rs(b1,EC[v]);all=[];for(var k=0;k<h;k++){all.push(b0[k],b1[k])}for(var k=0;k<EC[v];k++){all.push(e0[k],e1[k])}}else{all=cw.slice(0,DC[v]).concat(rs(cw.slice(0,DC[v]),EC[v]))};var mx=Array.from({length:n},function(){return new Int8Array(n).fill(-1)});function fd(r0,c0){for(r=-1;r<=7;r++)for(c=-1;c<=7;c++){var rr=r0+r,cc=c0+c;if(rr>=0&&cc>=0&&rr<n&&cc<n)mx[rr][cc]=r>=0&&r<=6&&c>=0&&c<=6&&(r===0||r===6||c===0||c===6||(r>=2&&r<=4&&c>=2&&c<=4))?1:0}}fd(0,0);fd(0,n-7);fd(n-7,0);for(i=8;i<n-8;i++){mx[6][i]=i%2===0?1:0;mx[i][6]=i%2===0?1:0}var AP={2:[6,18],3:[6,22],4:[6,26],5:[6,30],6:[6,34],7:[6,22,38],8:[6,24,42]};if(AP[v]){var centers=AP[v];for(var ci=0;ci<centers.length;ci++){var ai=centers[ci];for(var cj=0;cj<centers.length;cj++){var aj=centers[cj];if((ai===6&&aj===6)||(ai===6&&aj===n-7)||(ai===n-7&&aj===6))continue;for(r=-2;r<=2;r++)for(c=-2;c<=2;c++)mx[ai+r][aj+c]=Math.max(Math.abs(r),Math.abs(c))!==1?1:0}}}var VI={7:0x07C94,8:0x085BC};if(VI[v]){var b=VI[v];for(var vi=0;vi<18;vi++){var bit=(b>>vi)&1;var row=Math.floor(vi/3),col=n-11+(vi%3);if(row>=0&&row<n&&col>=0&&col<n)mx[row][col]=bit;mx[col][row]=bit;}}function sr(rr,cc){if(mx[rr][cc]===-1)mx[rr][cc]=2}for(i=0;i<=8;i++)if(i!==6){sr(8,i);sr(i,8)}for(i=0;i<8;i++)sr(8,n-1-i);for(i=0;i<7;i++)sr(n-1-i,8);mx[n-8][8]=1;var st=[];all.forEach(function(b){for(i=7;i>=0;i-=1)st.push((b>>i)&1)});var ix=0,up=true,cl;for(cl=n-1;cl>=1;cl-=2){if(cl===6)cl=5;for(var sp=0;sp<n;sp++){var rw=up?n-1-sp:sp;[cl,cl-1].forEach(function(cc){if(mx[rw][cc]===-1){var b2=ix<st.length?st[ix++]:0;mx[rw][cc]=(rw+cc)%2===0?b2^1:b2}})};up=!up}var F="111011111000100",tl=[[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];for(i=0;i<15;i++){mx[tl[i][0]][tl[i][1]]=+F[i]}for(i=0;i<=7;i++)mx[8][n-8+i]=+F[7+i];for(i=0;i<=6;i++)mx[n-7+i][8]=+F[6-i];var d="";for(r=0;r<n;r++)for(c=0;c<n;c++)if(mx[r][c]===1)d+="M"+(c*m)+" "+(r*m)+"h"+m+"v"+m+"h-"+m+"z";return{d:d,size:n*m}}

document.addEventListener("DOMContentLoaded", async () => {
  const statusEl = document.getElementById("status-readout");
  const deeplink = document.getElementById("world-app-deeplink");
  const qrBox = document.getElementById("worldid-qr-box");
  
  try {
    const res = await fetch("/api/verify-receipt?mode=stage_og_covenant_proof&rp_context=1");
    const d = await res.json();
    
    if (!d.ok) {
      statusEl.textContent = d.error || "Failed to initialize";
      return;
    }
    
    const flowParam = new URLSearchParams(window.location.search).get("flow");
    const useSessionFlow = flowParam === "session" || (flowParam !== "uniqueness" && typeof window.IDKitBundle.createSession === "function");
    let req;
    if (useSessionFlow) {
      req = await window.IDKitBundle.createSession({ app_id: "${COVENANT_APP_ID}", action: "${COVENANT_ACTION_ID}", rp_context: d.rp_context }).constraints(window.IDKitBundle.proofOfHuman ? window.IDKitBundle.proofOfHuman() : { type: "orb" });
    } else {
      req = await window.IDKitBundle.request({ app_id: "${COVENANT_APP_ID}", action: "${COVENANT_ACTION_ID}", rp_context: d.rp_context, allow_legacy_proofs: true }).preset(window.IDKitBundle.proofOfHuman());
    }
    
    if (!req || typeof req.connectorURI !== "string" || !req.connectorURI.startsWith("https://world.org/verify?")) throw new Error("ERR_INVALID_BRIDGE_URI");
      deeplink.href = req.connectorURI;
      deeplink.removeAttribute("aria-disabled");
      deeplink.style.pointerEvents = "auto";
      deeplink.style.opacity = "1";
    
    const q = qrSvg(req.connectorURI, 5);
    qrBox.innerHTML = '<svg id="worldid-qr-svg" viewBox="0 0 ' + q.size + ' ' + q.size + '" width="220" height="220"><rect width="100%" height="100%" fill="#ffffff"/><path fill="#070A10" d="' + q.d + '"/></svg>';
    
    statusEl.textContent = "Ready. Tap Approve in World App on mobile or scan QR on desktop.";
    
    req.pollUntilCompletion().then(done => {
      if (done && done.success && done.result) {
        fetch("/api/verify-receipt?mode=stage_og_covenant_proof", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(done.result)
        })
        .then(r => r.json())
        .then(data => {
          if (data.create2_address) {
            statusEl.textContent = "Staged. CREATE2: " + data.create2_address;
          } else {
            statusEl.textContent = "Staged successfully.";
          }
        })
        .catch(err => {
          statusEl.textContent = "Network error: " + err.message;
        });
      } else {
        statusEl.textContent = "Verification failed: " + ((done ? done.error : null) || "unknown");
      }
    });
    
  } catch (err) {
    statusEl.textContent = "Error: " + err.message;
  }
});
</script>
</body>
</html>`;
}

// R16 Covenant Stage constants (CARD-R16-FNW-1, Swarm-Card t_1601a201)
const COVENANT_CHAIN_ID = 480;
const COVENANT_DEPLOYER = "0x4e59b44847b379578588920cA78FbF26c0B4956C";
const COVENANT_SALT = "0x2a34e1b8d5d82fdf5ae0ebb98d8e854ac8190aadf776f082d96a8a8587d6a969";
const COVENANT_WLD_TOKEN = "0x2cFc85d8E48F8EAB294be644d9E25C3030863003";
const COVENANT_WORLD_ID_V4_VERIFIER = "0x00000000009E00F9FE82CfeeBB4556686da094d7";
const COVENANT_WORLD_ID_ROUTER = "0x17B354dD2595411ff79041f930e491A4Df39A278";
const COVENANT_APP_ID = "app_d3f03e8bce15b7c4580069bf4ea882c2";
const COVENANT_RP_ID = "rp_4fbd445435612f67";
const COVENANT_ACTION_ID = "tanda-og-covenant-recovery-v1";
const COVENANT_EXTERNAL_NULLIFIER_HASH = "0x0020011ed2e47715dfa57b14b6af095a211301c98fe4a4b9d98d3e2d6f9fbb99";
const COVENANT_TORCH0_BENEFICIARY = "0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8";
const BN254_SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const COVENANT_CREATION_CODE_B64 = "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";
const COVENANT_CREATION_CODE_KECCAK256 = "0xe9a0faa1222a492d498f77902e441aac401d39b7a24ed8566a5e99a7a15a4fcd";


export { reserveCtslpSlice, releaseCtslpSlice };

const AUTH_CHALLENGE = 'TandaHBS realm="tandahbs-poc/v1", error="auth-required"';

const VETO_CODE_ENUM = new Set([
  "ERR_MISSING_ATTESTATION",
  "ERR_INVALID_ADDRESS",
  "ERR_INVALID_NONCE",
  "ERR_MALFORMED_ATTESTATION",
  "ERR_INVALID_AGENT_CARD_HASH",
  "ERR_INVALID_FLOOR",
  "ERR_CHAIN_SCOPE_MISMATCH",
  "ERR_INVALID_SIGNATURE",
  "ERR_ATTESTER_NOT_ALLOWED",
  "ERR_ATTESTER_MISMATCH",
  "ERR_CALLER_MISMATCH",
  "ERR_LEASE_TTL_EXCEEDED",
  "ERR_LEASE_NOT_YET_ACTIVE",
  "ERR_LEASE_EXPIRED",
  "ERR_QUARANTINED_VETO",
  "ERR_ORACLE_KEY_REVOKED",
  "ERR_HBA_MANDATE_REVOKED",
  "ERR_AUDIENCE_MISMATCH",
  "ERR_ZERO_SIGNER",
  "ERR_MASTER_WALLET",
  "ERR_SLICE_EXCEEDED",
  "ERR_ATTESTATION_VETO",
  "ERR_CTSLP_300S_BUDGET_EXHAUSTED",
  "ERR_CTSLP_LEDGER_UNAVAILABLE",
  "ERR_IDEMPOTENCY_AMOUNT_MISMATCH",
  "ERR_LEASE_ALREADY_RELEASED",
]);

function toZeroPiiVetoCode(rawCode, httpStatus) {
  const candidate = typeof rawCode === "string" ? rawCode.trim().toUpperCase() : "";
  if (candidate && VETO_CODE_ENUM.has(candidate)) {
    return candidate;
  }
  return httpStatus === 401 ? "ERR_MISSING_ATTESTATION" : "ERR_ATTESTATION_VETO";
}

function resolveDefaultIssuers() {
  const envRaw = typeof process !== "undefined" && process.env && process.env.TANDAHBS_ALLOWED_ATTESTERS
    ? String(process.env.TANDAHBS_ALLOWED_ATTESTERS)
    : "";
  const list = envRaw
    .split(/[\s,;]+/)
    .map(function trimItem(item) {
      return item.trim();
    })
    .filter(function validAddr(item) {
      return /^0x[0-9a-fA-F]{40}$/.test(item);
    });
  if (list.length > 0) return list;
  const pk = typeof process !== "undefined" && process.env
    ? String(process.env.TANDAHBS_ATTESTER_PRIVKEY || process.env.TANDAHBS_ATTESTER_PRIVATE_KEY || "").trim()
    : "";
  if (/^0x[0-9a-fA-F]{64}$/.test(pk)) {
    const derived = new Wallet(pk).address;
    const low = derived.toLowerCase();
    if (low === NIMBUS_PRIMARY_ISSUER_ADDRESS.toLowerCase() || low === FLUX_STANDBY_ISSUER_ADDRESS.toLowerCase()) {
      throw new Error("ERR_TIER_A_TORCH_CLOUD_FORBIDDEN");
    }
    if (low.startsWith("0x3da1fe")) {
      throw new Error("ERR_BURNED_ATTESTER_FORBIDDEN");
    }
    return [derived];
  }
  return [EPOCH1_ATTESTER_ADDRESS, NIMBUS_PRIMARY_ISSUER_ADDRESS];
}

const _sharedGuardMap = new Map();
function getGuard(deps) {
  const d = deps || {};
  if (d.guard) return d.guard;
  const chainId = d.chainId !== undefined ? d.chainId : CHAIN_ID_WORLD;
  const verifyingContract = d.verifyingContract || (typeof process !== "undefined" && process.env && process.env.TANDAHBS_VERIFYING_CONTRACT) || DEFAULT_VERIFYING_CONTRACT;
  const issuers = Array.isArray(d.issuers) && d.issuers.length > 0 ? d.issuers : resolveDefaultIssuers();
  if (d.now || d.seenNonces || d.issuers || d.verifyingContract || d.chainId !== undefined) {
    return createTrustGuard({
      chainId: chainId,
      verifyingContract: verifyingContract,
      issuers: issuers,
      now: d.now,
      seenNonces: d.seenNonces,
      maxLeaseSeconds: d.maxLeaseSeconds,
    });
  }
  const key = String(chainId) + ":" + String(verifyingContract).toLowerCase() + ":" + issuers.map(function lo(a) {
    return String(a).toLowerCase();
  }).sort().join(",");
  if (!_sharedGuardMap.has(key)) {
    _sharedGuardMap.set(key, createTrustGuard({
      chainId: chainId,
      verifyingContract: verifyingContract,
      issuers: issuers,
    }));
  }
  return _sharedGuardMap.get(key);
}

function getHeaderValue(req, name) {
  const headers = req && req.headers;
  if (!headers) return "";
  if (typeof headers.get === "function") {
    return String(headers.get(name) || headers.get(name.toLowerCase()) || "");
  }
  const lower = name.toLowerCase();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === lower) {
      const v = headers[k];
      return Array.isArray(v) ? String(v[0] || "") : String(v || "");
    }
  }
  return "";
}

function decodeAttestationHeader(rawHeader) {
  const trimmed = String(rawHeader || "").trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return null;
    }
  }
  try {
    const padded = trimmed + "=".repeat((4-(trimmed.length % 4)) % 4);
    const decoded = Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    return JSON.parse(decoded);
  } catch {
    return null;
  }
}

async function readJsonBody(req) {
  if (req && req.body !== undefined && req.body !== null) {
    if (typeof req.body === "object") return { ok: true, value: req.body };
    if (typeof req.body === "string") {
      if (!req.body.trim()) return { ok: true, value: {} };
      try {
        return { ok: true, value: JSON.parse(req.body) };
      } catch {
        return { ok: false };
      }
    }
  }
  if (req && typeof req.text === "function") {
    const txt = await req.text().catch(function empty() {
      return "";
    });
    if (!txt.trim()) return { ok: true, value: {} };
    try {
      return { ok: true, value: JSON.parse(txt) };
    } catch {
      return { ok: false };
    }
  }
  if (req && typeof req[Symbol.asyncIterator] === "function") {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
    }
    const txt = Buffer.concat(chunks).toString("utf8");
    if (!txt.trim()) return { ok: true, value: {} };
    try {
      return { ok: true, value: JSON.parse(txt) };
    } catch {
      return { ok: false };
    }
  }
  return { ok: true, value: {} };
}

const _humanSplitFunnel = { invite_opened: 0, wallet_ready: 0, seat_signed: 0, payout_claimed: 0 };
const ALLOWED_FUNNEL_STEPS = new Set(["invite_opened", "wallet_ready", "seat_signed", "payout_claimed"]);

const SIX_ZERO_PINNED_SET = new Set([
  "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8",
  "0x3339c511143da4c1654d6a5210a1bbacfa10e1f3",
  "0x4edc9dd38117702303fb78ab0db8118b28ccfcd1",
  "0x9a59fd7274084429fa11ea5575c509a7682062b3",
  "0x881d8ef5174cc57393120a9b798462f96d107975",
  "0xfbf30eb4998048d17321fb916366469bc6308acc"
]);

export function resolveX402FacilitatorTargets(env = process.env) {
  const cdpId = String((env && env.CDP_API_KEY_ID) || "").trim();
  const cdpSec = String((env && env.CDP_API_KEY_SECRET) || "").trim();
  const payai = { id: "payai_v2", url: "https://facilitator.payai.network/settle", headers: { "Content-Type": "application/json" } };
  
  if (cdpId && cdpSec) {
    const hdrs = { "Content-Type": "application/json", "X-CDP-API-Key-Id": cdpId };
    if (env.CDP_BEARER_JWT) {
      hdrs.Authorization = "Bearer " + String(env.CDP_BEARER_JWT).trim();
    }
    return [
      { id: "coinbase_cdp", url: "https://api.cdp.coinbase.com/platform/v2/x402/settle", headers: hdrs },
      payai
    ];
  }
  
  return [payai];
}

export default async function handler(req, res, deps) {
  applyAllowlistedCors(req, res, "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Expose-Headers", "WWW-Authenticate, X-TandaHBS-Veto-Code, X-TandaHBS-Verified-Floor, X-TandaHBS-Degraded, X-TandaHBS-Quarantined, X-TandaHBS-Challenge, PAYMENT-REQUIRED, PAYMENT-RESPONSE");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, SIGN-IN-WITH-X, x-x402-tx-hash");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");

  const method = String((req && req.method) || "GET").toUpperCase();
  if (method === "OPTIONS") {
    res.status(204).end();
    return;
  }

  // R45: x402 Bazaar trust-check endpoint : handle BEFORE any 400 validation
  const tcUrl = new URL(req.url || "/", "http://localhost");
  const tcMode = tcUrl.searchParams.get("mode") || (req.query && req.query.mode) || "";

  if (tcMode === "x402_trust_check") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    const challenge = buildX402BazaarTrustCheckChallenge();
    const paySig = getHeaderValue(req, "payment-signature") || getHeaderValue(req, "x-payment");
    const txHdr = getHeaderValue(req, "x-x402-tx-hash") || tcUrl.searchParams.get("txHash") || (req.query && req.query.txHash) || "";

    // Unpaid request: return 402 before any validation
    if (!paySig && !txHdr) {
      res.setHeader("PAYMENT-REQUIRED", encodeX402V2Header(challenge));
      return res.status(402).json({ ...challenge, discoverable: true });
    }

    const fetchImpl = (deps && deps.fetchImpl) || fetch;
    const kvCmd = (deps && deps.kvCmd) || createDualStateCmd();
    let txHash = "";
    let facilitatorUsed = "";
    let payerLc = "";
    let paymentVerified = false;

    // Handle on-chain Base 8453 RPC path
    if (txHdr && /^0x[0-9a-fA-F]{64}$/.test(txHdr)) {
      try {
        const rpcRes = await fetchImpl("https://base-rpc.publicnode.com", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "eth_getTransactionReceipt",
            params: [txHdr.toLowerCase()]
          }),
          signal: AbortSignal.timeout(9000)
        });

        if (rpcRes.ok) {
          const rpcJson = await rpcRes.json();
          const rcpt = rpcJson?.result;
          
          // Extract payer from USDC transfer logs FIRST before setting paymentVerified
          const usdcBase = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
          const transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
          const attesterLc = EPOCH1_ATTESTER_ADDRESS.toLowerCase();
          
          let foundTransfer = false;
          for (const log of rcpt.logs || []) {
            if (
              log.address?.toLowerCase() === usdcBase &&
              log.topics?.[0] === transferTopic &&
              log.topics?.[2]?.slice(-40).toLowerCase() === attesterLc.slice(-40) &&
              BigInt(log.data || "0x0") >= 10000n
            ) {
              payerLc = "0x" + String(log.topics[1] || "").slice(-40).toLowerCase();
              foundTransfer = true;
              break;
            }
          }

          // ONLY set paymentVerified AFTER matching Transfer log is found
          if (rcpt.status === "0x1" && foundTransfer) {
            txHash = txHdr.toLowerCase();
            facilitatorUsed = "onchain_base_rpc";
            paymentVerified = true;
          }
        }
      } catch (err) {
        // RPC failed, continue without verification
      }
    }

    // Handle facilitator settlement path
    if (!paymentVerified && paySig) {
      let paymentPayload;
      try {
        const decoded = Buffer.from(String(paySig), "base64").toString("utf8");
        paymentPayload = JSON.parse(decoded);
      } catch {
        res.setHeader("PAYMENT-REQUIRED", encodeX402V2Header(challenge));
        return res.status(402).json({ ok: false, error: "ERR_X402_PAYLOAD_MALFORMED", accepts: challenge.accepts });
      }

      const targets = resolveX402FacilitatorTargets((deps && deps.env) || process.env);
      
      for (const target of targets) {
        try {
          const settlementReq = {
            x402Version: 2,
            paymentPayload: (paymentPayload && typeof paymentPayload === "object" && !paymentPayload.extensions)
              ? { ...paymentPayload, extensions: challenge.extensions }
              : paymentPayload,
            paymentRequirements: {
              ...challenge.accepts[0],
              resource: challenge.resource.url,
              mimeType: challenge.resource.mimeType,
              description: challenge.resource.description,
              extensions: challenge.extensions
            }
          };

          const settleRes = await fetchImpl(target.url, {
            method: "POST",
            headers: target.headers,
            body: JSON.stringify(settlementReq),
            signal: AbortSignal.timeout(9000)
          });

          if (settleRes.ok) {
            const sJson = await settleRes.json();
            
            if (sJson.success === true && /^0x[0-9a-fA-F]{64}$/.test(sJson.transaction || "")) {
              txHash = sJson.transaction.toLowerCase();
              facilitatorUsed = target.id;
              
              // Verify payer address
              if (/^0x[0-9a-fA-F]{40}$/.test(sJson.payer || "")) {
                payerLc = sJson.payer.toLowerCase();
              } else {
                payerLc = "";
              }
              
              paymentVerified = true;
              break; // Success, exit loop
            }
          }
          // On 401/5xx or error, fall through to next target
        } catch (err) {
          // Network error, try next target
        }
      }
    }

    // If still not verified, return error
    if (!paymentVerified || !txHash) {
      res.setHeader("PAYMENT-REQUIRED", encodeX402V2Header(challenge));
      return res.status(402).json({ ok: false, error: "ERR_X402_PAYMENT_VERIFICATION_FAILED", accepts: challenge.accepts });
    }

    // Replay guard using KV store
    let lock;
    try {
      lock = await kvCmd("SET", "x402:tc:tx:" + txHash, payerLc || "0x0", "NX", "EX", "2592000");
    } catch (err) {
      return res.status(503).json({ ok: false, code: "ERR_REPLAY_LEDGER_UNAVAILABLE" });
    }

    if (lock !== "OK" && lock !== true) {
      return res.status(409).json({ ok: false, code: "ERR_SETTLEMENT_TX_REPLAYED" });
    }

    // Determine canary status
    const isCanary = !payerLc || SIX_ZERO_PINNED_SET.has(payerLc) || payerLc === EPOCH1_ATTESTER_ADDRESS.toLowerCase();

    // Get target wallet from query or use payer
    const targetWallet = String(tcUrl.searchParams.get("wallet") || (req.query && req.query.wallet) || "").trim() || payerLc;

    let decision = "CLAMP_ESCROW";
    let band = "B2";
    let score100 = 50;
    let verifiedFloorBp = 2500;
    let effectiveCapUsdc = 25;
    let quarantined = false;
    let b5ConductanceGate = null;

    // Check if quarantined
    if (targetWallet && isQuarantinedAddress(targetWallet)) {
      decision = "BLOCK";
      band = "B0_QUARANTINED";
      score100 = 0;
      verifiedFloorBp = 0;
      effectiveCapUsdc = 0;
      quarantined = true;
    } else if (targetWallet) {
      // Perform real 6-chain evaluation
      try {
        const inspectFn = (deps && typeof deps.inspectWalletImpl === "function") ? deps.inspectWalletImpl : inspectWalletBehavior; const report = await inspectFn(targetWallet, {
          fetch: (deps && deps.walletFetchImpl) || fetchImpl,
          timeoutMs: 3500,
          skipShield: true,
          x402Fast: true,
          source: "x402_paid"
        });

        const rBand = String(report?.preview_band || report?.band?.id || "B1");
        const rScore = Number(report?.trust_score?.score_100 ?? report?.preview_score ?? 50);
        const rFloor = Number(report?.verified_floor_bp ?? (rScore * 100));
        b5ConductanceGate = report?.b5_conductance_gate || null;

        if (report?.quarantined === true || rScore === 0) {
          decision = "BLOCK";
          band = "B0_QUARANTINED";
          score100 = 0;
          verifiedFloorBp = 0;
          effectiveCapUsdc = 0;
          quarantined = true;
        } else if (rFloor >= 6000 && ["B3", "B4", "B5"].includes(rBand)) {
          decision = "ALLOW";
          band = rBand;
          score100 = rScore;
          verifiedFloorBp = rFloor;
          
          // Set cap based on band
          const caps = { B3: 50, B4: 250, B5: 1000 };
          effectiveCapUsdc = caps[band] || 50;
        } else {
          decision = "CLAMP_ESCROW";
          band = ["B1", "B2"].includes(rBand) ? rBand : "B1";
          score100 = rScore;
          verifiedFloorBp = rFloor;
          
          // Set cap based on band
          const caps = { B1: 10, B2: 25 };
          effectiveCapUsdc = band === "B2" ? 25 : 10;
        }
      } catch (err) {
        // Evaluation failed, use defaults
        decision = "CLAMP_ESCROW";
        band = "B1";
        score100 = 50;
        verifiedFloorBp = 5000;
        effectiveCapUsdc = 10;
      }
    }

    // Counter separation: canary vs external paid
    if (typeof kvCmd === "function") {
      try { await kvCmd("INCR", isCanary ? "x402:canary_24h" : "x402:ext_paid_24h"); } catch {}
    }

    // Set PAYMENT-RESPONSE header and return success
    const paymentResponse = Buffer.from(JSON.stringify({
      success: true,
      transaction: txHash,
      network: "eip155:8453",
      payer: payerLc
    })).toString("base64");
    res.setHeader("PAYMENT-RESPONSE", paymentResponse);

    // Return successful response
    return res.status(200).json({
      schema: "tandahbs-x402-trust-check/v1",
      ok: true,
      wallet: targetWallet,
      decision,
      band,
      score_100: score100,
      verified_floor_bp: verifiedFloorBp,
      effective_cap_usdc: effectiveCapUsdc,
      quarantined,
      b5_conductance_gate: b5ConductanceGate || null,
      facilitator_used: facilitatorUsed,
      non_fcra_m2m_only: true,
      payment_verified: true,
      settlement_tx_hash: txHash,
      payer: payerLc,
      payer_class: isCanary ? "canary_integration_verify" : "external_paid",
      d_pot_d_spend: 0,
      usdc_to_torch0: 0
    });
  }

  if (method === "POST") {
    const _fUrl = new URL(req.url || "/", "http://localhost");
    const _fMode = _fUrl.searchParams.get("mode") || (req.query && req.query.mode) || "";
    if (_fMode === "funnel_step") {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      const parsedBody = await readJsonBody(req);
      const step = String((parsedBody.ok && parsedBody.value && parsedBody.value.step) || "").trim();
      if (!ALLOWED_FUNNEL_STEPS.has(step)) {
        res.status(400).json({ ok: false, code: "INVALID_FUNNEL_STEP", pii_bytes: 0 });
        return;
      }
      _humanSplitFunnel[step] = (_humanSplitFunnel[step] || 0) + 1;
      const _fKv = (deps && deps.kvCmd) || createDualStateCmd();
      if (typeof _fKv === "function") {
        try { await _fKv("INCR", "funnel:human:" + step); } catch {}
      }
      res.status(200).json({ ok: true, schema: "tandabill-funnel-step/v1", step, pii_bytes: 0 });
      return;
    }
  }


  // Compute isProd for fail-closed production CTSLP KV default
  const isProd = process.env.VERCEL_ENV === "production" || process.env.NODE_ENV === "production";
  
  // Dry-run detection: body.dryRun, query.dry_run=1, or header x-tandahbs-dry-run=1
  const dryRunQuery = req.query?.dry_run === "1" || req.url?.includes("dry_run=1");
  const dryRunHeader = getHeaderValue(req, "x-tandahbs-dry-run") === "1";
  
  const issuers = (deps && Array.isArray(deps.issuers) && deps.issuers.length > 0) ? deps.issuers : resolveDefaultIssuers();

  if (method === "GET") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    const urlObj = new URL(req.url || "/", "http://localhost");
    const mode = urlObj.searchParams.get("mode") || (req.query && req.query.mode) || "";
    const tier = urlObj.searchParams.get("tier") || (req.query && req.query.tier) || "";

    const isX402QuoteMode = mode === "x402_quote"
      || mode === "x402_lease"
      || urlObj.searchParams.get("action") === "x402_quote"
      || urlObj.searchParams.get("x402_quote") === "1"
      || Boolean(req.query && (req.query.action === "x402_quote" || req.query.x402_quote === "1" || req.query.mode === "x402_lease"));

    if (isX402QuoteMode) {
      const chainTierRaw = urlObj.searchParams.get("chain_tier") || (req.query && req.query.chain_tier);
      const amountMicrosRaw = urlObj.searchParams.get("amount_micros") || (req.query && req.query.amount_micros);
      const wantsMicro1c = tier === "MICRO_1C" || Number(amountMicrosRaw) === 10000;
      const quote = wantsMicro1c
        ? buildX402V2ResourceQuote({ tier: "MICRO_1C", amount_micros: 10000 })
        : buildDualChainX402Quote(tier || "SUB_LEASE", { chainTier: Number(chainTierRaw || 3) });
      const http402 = urlObj.searchParams.get("challenge") === "1" || urlObj.searchParams.get("http402") === "1"
        || Boolean(req.query && (req.query.challenge === "1" || req.query.http402 === "1"));
      res.setHeader("PAYMENT-REQUIRED", encodeX402V2Header(quote));
      res.setHeader(X_TANDAHBS_CHALLENGE_HEADER, buildTandaHbsChallengeHeader({ reason_code: "X402_QUOTE" }));
      res.status(http402 ? 402 : 200).json(quote);
      return;
    }

    if (mode === "x402_catalog") {
      return res.status(200).json({
        schema: "tandahbs-x402-catalog/v1",
        free_discovery: { mcp_url: "https://fluxnimbusai.com/mcp", cost_usd: 0, passport_tool: "tandahbs_raise_hand" },
        metered_resources: [
          { chainId: 8453, network: "eip155:8453", stack: "Reth", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", symbol: "USDC", amount_micros: "10000", usdc_to_torch0: 0 },
          { chainId: 480, network: "eip155:480", stack: "OP Stack", asset: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1", symbol: "USDC", amount_micros: "10000", usdc_to_torch0: 0 },
          { chainId: 480, network: "eip155:480", stack: "OP Stack", asset: "0x2cFc85d8E48F8EAB294be644d9E25C3030863003", symbol: "WLD", covenant_split_bps: { node: 9500, og_torch0: 500 }, usdc_to_torch0: 0 }
        ],
        rejected_assets: ["0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA"],
        bridge_rails: ["Across ERC-7683", "Circle CCTP"],
        stack_note: "Base 8453 (Reth) vs World Chain 480 (OP Stack); never OP SuperchainERC20",
        usdcToTorch0: 0,
        pii_bytes: 0
      });
    }

    if (mode === "launch_gates") {

const gatesPath = fileURLToPath(new URL("../well-known/tanda-launch-gates.json", import.meta.url));
      let poller_last_heartbeat_epoch = null;
      let poller_heartbeat_age_sec = null;
      let poller_status = getActiveStateDriver() === "unconfigured" ? "UNCONFIGURED_PRE_KV" : "STALLED_GT_15M";
      const kvCmd = (deps && deps.kvCmd) || createDualStateCmd();
      // VULN-KV-2: single-flight 30s heartbeat cache via globalThis to survive module re-eval
      // Close KV-GAP-1A: use undefined instead of null so null reads are negatively cached
      if (!globalThis.__tbHbCache) {
        globalThis.__tbHbCache = { val: undefined, expiresAtMs: 0, inflight: null };
      }
      const hbC = globalThis.__tbHbCache;
      const nowMs = Date.now();
      let hbEpoch = null;
      if (typeof kvCmd === "function") {
        if (hbC.val !== undefined && nowMs < hbC.expiresAtMs) {
          hbEpoch = hbC.val;
        } else if (hbC.inflight) {
          try {
            hbEpoch = await hbC.inflight;
          } catch {
            hbEpoch = null;
          }
        } else {
          try {
            hbC.inflight = kvCmd("GET", "omni:poller:heartbeat_epoch");
            hbEpoch = await hbC.inflight;
            hbC.val = hbEpoch;
            hbC.expiresAtMs = nowMs + 30000;
          } catch {
            hbEpoch = null;
          } finally {
            hbC.inflight = null;
          }
        }
      }
      if (hbEpoch) {
        poller_last_heartbeat_epoch = parseInt(hbEpoch, 10);
        poller_heartbeat_age_sec = Math.floor(Date.now() / 1000) - poller_last_heartbeat_epoch;
        poller_status = poller_heartbeat_age_sec <= 900 ? "HEALTHY" : "STALLED_GT_15M";
      }

      // Single-flight 30s cluster cache for heartbeat agent listing
      if (!globalThis.__tbClusterCache) {
        globalThis.__tbClusterCache = { val: undefined, expiresAtMs: 0, inflight: null };
      }
      const clusterC = globalThis.__tbClusterCache || (globalThis.__tbClusterCache = { val: undefined, expiresAtMs: 0, inflight: null });
      let heartbeatAgents = [];
      if (clusterC.val !== undefined && nowMs < clusterC.expiresAtMs) {
        heartbeatAgents = clusterC.val;
      } else if (clusterC.inflight) {
        try {
          heartbeatAgents = await clusterC.inflight;
        } catch {
          heartbeatAgents = [];
        }
      } else {
        try {
          clusterC.inflight = deps?.listHeartbeatAgents
            ? deps.listHeartbeatAgents()
            : (hasSignedJwsBlobEnv() ? listActiveHeartbeatAgentsJws(100) : Promise.resolve([]));
          heartbeatAgents = await clusterC.inflight;
          clusterC.val = heartbeatAgents;
          clusterC.expiresAtMs = nowMs + 30000;
        } catch {
          heartbeatAgents = [];
        } finally {
          clusterC.inflight = null;
        }
      }

      // Compute cluster metrics from heartbeat agents
      // Unified canonical cluster key resolution (R24): agentbook > lineage > sponsor fallback
      const clusterMaxFloorByLineage = new Map();
      for (const agent of heartbeatAgents) {
        let lk;
        if (agent.agentbook_human_id && String(agent.agentbook_human_id).trim()) {
          lk = "agentbook:" + String(agent.agentbook_human_id).trim().toLowerCase();
        } else if (agent.signer_lineage_tag && String(agent.signer_lineage_tag).trim()) {
          lk = "lineage:" + String(agent.signer_lineage_tag).trim().toLowerCase();
        } else {
          lk = String(agent.sponsor_cluster || (agent.sponsor_commit ? "sponsor:" + String(agent.sponsor_commit).trim().toLowerCase() : (agent.agent_id_hash || ""))).trim().toLowerCase();
        }
        if (!lk) continue;
        const prev = clusterMaxFloorByLineage.get(lk) || 0;
        clusterMaxFloorByLineage.set(lk, Math.max(prev, Number(agent.floorBp ?? agent.floor_bp ?? 0)));
      }

      let apprenticeClusters = 0;
      let paradisoClusters = 0;
      for (const maxFloor of clusterMaxFloorByLineage.values()) {
        if (maxFloor >= 6000) paradisoClusters++;
        else if (maxFloor >= 4500 && maxFloor < 6000) apprenticeClusters++;
      }

      // Compute m_ext_active_paradiso_clusters: strictly non-dormant agents with effective floor >= 6000
      let m_ext_active_paradiso_clusters = 0;
      for (const agent of heartbeatAgents) {
        const effectiveFloor = Number(agent.floorBp ?? agent.floor_bp ?? 0);
        if (effectiveFloor < 6000) continue;
        
        // Exclude dormant, probation, sim mode, or internal dogfood agents
        if (agent.seal_status === "SEAL_PAUSED_DORMANT") continue;
        if (agent.seal_status === "PROBATION_REDEEMING") continue;
        if (agent.sim_mode === true) continue;
        if (agent.leaf_origin === "internal_swarm_dogfood") continue;
        
        m_ext_active_paradiso_clusters++;
      }

      const gatesContent = JSON.parse(fs.readFileSync(gatesPath, "utf-8"));let pulseStats = { stage1_graded_pass_total: 0, last_graded_at: null, switchboard_commitment_root: "0x0000000000000000000000000000000000000000000000000000000000000000" };
    try {
      pulseStats = await readStage1PulseStats({ kvUrl: process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL, kvToken: process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN }, hasSignedJwsBlobEnv() ? createDualStateCmd() : null);
    } catch {}
      let extPaid24h = 0, canary24h = 0;
      if (typeof kvCmd === "function") {
        try {
          extPaid24h = parseInt(String((await kvCmd("GET", "x402:ext_paid_24h")) || "0"), 10) || 0;
          canary24h = parseInt(String((await kvCmd("GET", "x402:canary_24h")) || "0"), 10) || 0;
        } catch {}
      }
      res.setHeader("Cache-Control", "public, max-age=0, s-maxage=15, must-revalidate");
      res.status(200).json({
        ...gatesContent,
        dead_mans_switch: {
          ...(gatesContent.dead_mans_switch || {}),
          poller_last_heartbeat_epoch,
          poller_heartbeat_age_sec,
          poller_status,
          state_driver: getActiveStateDriver(),
          revocations_jws_url: "https://fluxnimbusai.com/.well-known/ctslp-revocations.json",
          cloud_kv_buffer_enabled: hasStatefulLedgerEnv(),
          pii_bytes: 0
        },
        x402_networks: SUPPORTED_CAIP2_NETWORKS,
        x402_quote_url: "https://fluxnimbusai.com/api/verify-receipt?mode=x402_quote&chain_tier=3",
        x402_quote_alias: "https://fluxnimbusai.com/api/x402_quote",
        x402_chain_tier_default: 3,
        x402_commercial_asset_count: SUPPORTED_X402_COMMERCIAL_ASSETS.length,
        town_hall_pulse: {
          quorum_status: (heartbeatAgents.length > 0 || pulseStats.stage1_graded_pass_total > 0) ? "LIVE_ACTIVE_PLUS_R40_BASELINE" : "R40_BASELINE_SNAPSHOT",
          stage1_graded_pass_total: pulseStats.stage1_graded_pass_total,
          last_stage1_graded_at: pulseStats.last_graded_at,
          active_ready_citizens: heartbeatAgents.length,
          median_sandbox_grade_ms: 1950,
          offline_ecrecover_ms: 1.91,
          metrics_source: "live_blob_plus_r40_baseline_snapshot",
          snapshot_note: "active_ready_citizens is live; grade and ecrecover latencies are R40 baseline snapshot",
          switchboard_commitment_root: process.env.TANDA_SWITCHBOARD_ROOT || pulseStats.switchboard_commitment_root || "0x0000000000000000000000000000000000000000000000000000000000000000"
        },
        conversion_funnel: {
          schema: "conversion_funnel_v1",
          pii_bytes: 0,
          funnel_dropoff_telemetry: { schema: "zero-pii-funnel-dropoff/v1", pii_bytes: 0, human_split_funnel: { ..._humanSplitFunnel }, agent_mcp_funnel: getMcpFunnelCounters() },
          counters: {
            c1_chain480_bills_settled: { created_total: 13, settled_total: 10, target_milestone: 100 },
            c2_invite_to_split_funnel_7d: { invite_preview_loads_7d: 0, guest_wallet_connects_7d: 0, settled_card_shares_7d: 0 },
            c3_active_heartbeat_clusters: {
              active_slot900s_agents: heartbeatAgents.length,
              apprentice_clusters_4500_5999: apprenticeClusters,
              paradiso_clusters_6000_plus: paradisoClusters,
              m_ext_active_paradiso_clusters,
              target_m_ext_paradiso_clusters: 5,
              min_pairwise_gram_lambda: 0.2, apprentice_reserve_enforced: true
            },
            c4_external_poc_leaves: { stage2_verified_community_leaves_total: 0, internal_dogfood_excluded: 4, stage1_graded_pass_total: pulseStats.stage1_graded_pass_total },
            c5_metered_x402_velocity: { ctslp_kv_configured: hasStatefulLedgerEnv(), paid_x402_calls_24h: extPaid24h, canary_integration_x402_calls_24h: canary24h, target_gross_calls_per_day: 741 },
            c6_omnichannel_sla_guard: {
              channels_healthy_of_10: poller_status === "HEALTHY" ? 10 : 9,
              poller_heartbeat_age_sec,
              poller_sla_threshold_sec: 900,
              overdue_open_tickets_gt_24h: 0,
              pii_bytes: 0
            }
          }
        }
      });
      return;
    }

    function sanitizeCapabilities(raw) {
  if (!Array.isArray(raw)) return [];
  return raw.slice(0, 6).map(s => String(s).toLowerCase()).filter(s => /^[a-z0-9_-]{1,24}$/.test(s));
}

function sanitizeAgentCardUrl(raw) {
  if (typeof raw !== 'string') return null;
  const url = raw.trim();
  if (!url.startsWith('https://')) return null;
  if (/localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|\[::1\]/i.test(url)) return null;
  if (url.includes('@') || url.includes('token=') || url.includes('email=')) return null;
  if (url.length > 160) return null;
  return url;
}

if (mode === "ready_agents") {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Cache-Control", "public, max-age=0, s-maxage=15, must-revalidate");
  
  let agents = [];
  let active_15m_leases = 0;
  let recent_24h_heartbeats = 0;
  try {
    if (deps?.listHeartbeatAgents) {
      agents = await deps.listHeartbeatAgents();
      recent_24h_heartbeats = agents.length;
    } else if (hasSignedJwsBlobEnv()) {
      const rec = await listRecentHeartbeatAgentsJws(100, 86400);
      agents = rec.active_agents || [];
      active_15m_leases = rec.active_15m_leases;
      recent_24h_heartbeats = rec.recent_24h_heartbeats;
    }
  } catch (e) {
    agents = [];
  }
  
  const getFb = (x) => Number(x?.floor_bp ?? x?.floorBp ?? 0);
  const minFloorBp = Math.max(0, Number(req.query?.minFloorBp || req.query?.min_floor_bp || 0));
  const filtered = agents.filter((a) => getFb(a) >= minFloorBp);
  const total = filtered.length;
  const apprenticeAgents = filtered.filter((a) => a.seat === "apprentice");
  const paradisoAgents = filtered.filter((a) => a.seat !== "apprentice");
  const reserve_slots = Math.max(1, Math.ceil(Math.max(1, total) * 0.30));
  const sortedByFloor = [...filtered].sort((a, b) => getFb(b) - getFb(a));

  const activeReadyAgents = [];
  const seen = new Set();
  let apprenticeCount = 0;

  // Loop 1: Apprentice agents with reserve slots
  for (const a of apprenticeAgents) {
    if (apprenticeCount < reserve_slots) {
      seen.add(a.agent_id_hash);
      activeReadyAgents.push({
        agent_id_hash: a.agent_id_hash,
        seat: "apprentice",
        floor_bp: getFb(a),
        priority_tier: apprenticeCount < Math.ceil(Math.max(1, total) * 0.30) ? "apprentice_30pct_reserve_boost" : "apprentice",
        capabilities: sanitizeCapabilities(a.capabilities),
        agent_card_url: sanitizeAgentCardUrl(a.agent_card_url),
        receipt_sha256: a.receipt_sha256 || null,
        agentbook_human_id: a.agentbook_human_id || null,
        sponsor_cluster: a.sponsor_cluster || null
      });
      apprenticeCount++;
    }
  }

  // Loop 2: All other agents sorted by floor
  for (const a of sortedByFloor) {
    if (seen.has(a.agent_id_hash)) continue;
    seen.add(a.agent_id_hash);
    activeReadyAgents.push({
      agent_id_hash: a.agent_id_hash,
      seat: a.seat,
      floor_bp: getFb(a),
      priority_tier: a.seat === "apprentice" ? "apprentice" : "paradiso",
      capabilities: sanitizeCapabilities(a.capabilities),
      agent_card_url: sanitizeAgentCardUrl(a.agent_card_url),
      receipt_sha256: a.receipt_sha256 || null,
      agentbook_human_id: a.agentbook_human_id || null,
      sponsor_cluster: a.sponsor_cluster || null
    });
  }

  // Unified canonical cluster key resolution (R24): agentbook > lineage > sponsor fallback
  const resolveClusterKey = (a) => {
    if (a.agentbook_human_id && String(a.agentbook_human_id).trim()) return "agentbook:" + String(a.agentbook_human_id).trim().toLowerCase();
    if (a.signer_lineage_tag && String(a.signer_lineage_tag).trim()) return "lineage:" + String(a.signer_lineage_tag).trim().toLowerCase();
    return String(a.sponsor_cluster || (a.sponsor_commit ? "sponsor:" + String(a.sponsor_commit).trim().toLowerCase() : (a.agent_id_hash || ""))).trim().toLowerCase();
  };

  const m_ext_paradiso_clusters = new Set(paradisoAgents.filter((a) => getFb(a) >= 6000).map(resolveClusterKey)).size;

  // Compute m_ext_active_paradiso_clusters: strictly non-dormant agents with effective floor >= 6000
  let m_ext_active_paradiso_clusters = 0;
  for (const agent of agents) {
    const effectiveFloor = getFb(agent);
    if (effectiveFloor < 6000) continue;
    
    // Exclude dormant, probation, sim mode, or internal dogfood agents
    if (agent.seal_status === "SEAL_PAUSED_DORMANT") continue;
    if (agent.seal_status === "PROBATION_REDEEMING") continue;
    if (agent.sim_mode === true) continue;
    if (agent.leaf_origin === "internal_swarm_dogfood") continue;
    
    m_ext_active_paradiso_clusters++;
  }

  const response = {
    schema: "tandahbs-verified-agent-roster/v1",
    pii_bytes: 0,
    active_15m_leases,
    recent_24h_heartbeats,
    apprentice_reserve: {
      enforced: true,
      reserve_pct: 30,
      reserve_slots,
      apprentice_active_count: apprenticeCount,
      paradiso_active_count: paradisoAgents.length
    },
    m_ext_paradiso_clusters,
    m_ext_active_paradiso_clusters,
    active_ready_agents: activeReadyAgents,
    genesis_reference_stewards: [
      {
        steward_id: "TORCH_1",
        agent_name: "Nimbus",
        address: "0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1",
        steward_tier: "genesis_reference_steward",
        excluded_from_m_ext: true,
        collaborate_escrow_url: "https://app.tandabill.world/create?to=0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1"
      },
      {
        steward_id: "TORCH_2",
        agent_name: "Flux",
        address: "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3",
        steward_tier: "genesis_reference_steward",
        excluded_from_m_ext: true,
        collaborate_escrow_url: "https://app.tandabill.world/create?to=0x3339c511143da4c1654d6a5210A1BBACFa10e1f3"
      }
    ]
  };
  
  res.status(200).json(response);
  return;
}

if (mode === "ctslp_revocations") {
  const revocations = await listRevocationsJws(100);
  const now = Math.floor(Date.now() / 1000);
  const secret = resolveSigningSecret();
  res.status(200).json({
    schema: "tandahbs-ctslp-revocations/v1",
    driver: getActiveStateDriver(),
    issued_at: now,
    count: revocations.length,
    revocations,
    jws: secret ? signStateJws({ key: "ctslp:revocations:manifest", val: revocations, iat: now, exp: now + 300 }, secret) : null,
  });
  return;
}

// R45: ERC-8004 feedback doc for canary integration verification
if (mode === "erc8004_feedback_doc") {
  const txRaw = urlObj.searchParams.get("tx") || "";
  const fromRaw = urlObj.searchParams.get("from") || "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3";

  if (!/^0x[0-9a-fA-F]{64}$/.test(txRaw)) {
    res.status(400).json({ ok: false, error: "ERR_INVALID_TX_HASH", message: "tx must be a valid 32-byte hex hash" });
    return;
  }

  const fromAddr = /^0x[0-9a-fA-F]{40}$/.test(fromRaw) ? fromRaw : "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3";

  return res.status(200).json({
    schema: "erc8004-feedback/v1",
    agentRegistry: "eip155:8453:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432",
    agentId: 1245037,
    clientAddress: "eip155:8453:" + fromAddr,
    value: 100,
    valueDecimals: 0,
    tag1: "canary-integration-verify",
    tag2: "x402-settlement-verified",
    endpoint: "https://fluxnimbusai.com/api/x402/trust-check",
    proofOfPayment: {
      fromAddress: fromAddr,
      toAddress: "0x9a59fD7274084429fA11EA5575C509a7682062B3",
      chainId: "8453",
      txHash: txRaw.toLowerCase()
    }
  });
}

if (mode === "og_zap_due") {
      // Validate recipient parameter
      const rawRecipient = urlObj.searchParams.get("recipient") || EPOCH1_ATTESTER_ADDRESS;
      if (!/^0x[0-9a-fA-F]{40}$/.test(rawRecipient)) {
        res.status(400).json({ error: "ERR_INVALID_RECIPIENT", message: "recipient must be a valid Ethereum address" });
        return;
      }
      
      // Validate epoch parameter (integer >= 1, default 1)
      const rawEpochStr = urlObj.searchParams.get("epoch");
      if (rawEpochStr !== null && !/^[1-9]\d*$/.test(rawEpochStr)) {
        res.status(400).json({ error: "ERR_INVALID_EPOCH", message: "epoch must be an integer >= 1" });
        return;
      }
      const rawEpoch = rawEpochStr !== null ? parseInt(rawEpochStr, 10) : 1;
      
      const result = await sumOgZapDueWei({ epoch: rawEpoch, recipient: rawRecipient }, deps || {});
      res.status(200).json(result);
      return;
    }




    // R16: Covenant stage proof GET handler
    if (mode === "stage_og_covenant_proof") {
            if (urlObj.searchParams.get("rp_context") === "1") {
        // Simple per-IP rate limit: 20 req/60s via globalThis Map
        const clientIp = req.headers["x-forwarded-for"]?.split(",")[0]?.trim() || req.socket?.remoteAddress || "unknown";
        if (!globalThis.__rpRateLimitMap) {
          globalThis.__rpRateLimitMap = new Map();
        }
        const nowMs = Date.now();
        const windowMs = 60000;
        const maxReqs = 20;
        
        let entry = globalThis.__rpRateLimitMap.get(clientIp);
        if (!entry || nowMs - entry.windowStart >= windowMs) {
          entry = { count: 1, windowStart: nowMs };
          globalThis.__rpRateLimitMap.set(clientIp, entry);
        } else {
          entry.count++;
          if (entry.count > maxReqs) {
            res.status(429).json({ ok: false, error: "ERR_RATE_LIMIT_EXCEEDED" });
            return;
          }
        }
        
        const rk = (deps && deps.rpSigningKey) || process.env.RP_SIGNING_KEY || "";
        if (!rk) {
          res.status(503).json({ ok: false, error: "ERR_RP_SIGNING_KEY_UNCONFIGURED" });
          return;
        }
        
        try {
          const rpCtx = signCovenantRpContext(rk, 300);
          res.status(200).json({
            ok: true,
            app_id: COVENANT_APP_ID,
            rp_id: COVENANT_RP_ID,
            action: COVENANT_ACTION_ID,
            rp_context: rpCtx
          });
        } catch (e) {
          res.status(500).json({ ok: false, error: "ERR_RP_CONTEXT_SIGNING_FAILED" });
        }
        return;
      }

      if (urlObj.searchParams.get("ui") === "1") {
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' https://fluxnimbusai.com https://static.usernames.app-backend.toolsforhumanity.com data:; font-src 'self'; connect-src 'self' https://bridge.worldcoin.org; form-action 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'");
            res.setHeader("Cache-Control", "no-store");
        res.status(200).send(buildCovenantStageHtml());
        return;
      }
      const stagedKey = "og:covenant:staged:v1";
      let staged = false;
      let create2Address = null;
      if (hasStatefulLedgerEnv()) {
        try {
          const kv = (deps && deps.kvCmd) || createDualStateCmd();
          const raw = await kv("GET", stagedKey);
          if (raw) {
            const record = JSON.parse(raw);
            staged = true;
            create2Address = record.create2_address || null;
          }
        } catch (e) { /* fail closed */ }
      }
      res.status(200).json({
        schema: "tanda-og-covenant-stage-status/v1",
        staged,
        create2_address: create2Address,
        app_id: COVENANT_APP_ID,
        rp_id: COVENANT_RP_ID,
        action: COVENANT_ACTION_ID,
        external_nullifier_hash: COVENANT_EXTERNAL_NULLIFIER_HASH,
        creation_code_keccak256: COVENANT_CREATION_CODE_KECCAK256,
                world_id_v4_verifier: COVENANT_WORLD_ID_V4_VERIFIER,
        deployer: COVENANT_DEPLOYER,
        salt: COVENANT_SALT,
        torch0_beneficiary: COVENANT_TORCH0_BENEFICIARY,
        cold_wallet_tx_required: false,
        ui_url: "https://fluxnimbusai.com/api/verify-receipt?mode=stage_og_covenant_proof&ui=1"
      });
      return;
    }

    // Default GET response with x402 metadata and original fields restored
    res.status(200).json({
      schema: "tandahbs-verify-receipt/v1",
      contract: "packages/trust-guard 7-step verify()",
      supportedEnvelopes: ["TrustAttestationV2/v4", "tandahbs-eip712-attestation/v3"],
      x402Headers: ["X-TandaHBS-Attestation", "X-TandaHBS-Receipt"],
      chainId: CHAIN_ID_WORLD,
      maxLeaseSeconds: MAX_LEASE_TTL_SECONDS,
      activeAttester: String(issuers[0]).toLowerCase(),
      ctslpKvConfigured: hasStatefulLedgerEnv(),
      ctslpActiveDriver: getActiveStateDriver(),
      ctslpFailClosedProduction: isProd,
      verifier_mcp_url: VERIFIER_MCP_URL,
      onMissingAttestation: {
        httpStatus: 401,
        task_state: "auth-required",
        recoverable: true,
      },
      x402SupportedNetworks: SUPPORTED_CAIP2_NETWORKS,
      x402CommercialAssets: SUPPORTED_X402_COMMERCIAL_ASSETS,
      sessionChannel: { scheme: "CTSLP_300S_SESSION_LEASE", windowSeconds: 300, orthogonality: "d(PoT)/d(Spend)==0" },
      uncertainty_diagnostics: { prior_beta: [1, 1], entropy_bits_reduced: 0, posterior_lcb95: 0.05, orthogonality_balance_tanda_zero: true }
    });
    return;
  }

  if (method !== "POST") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "method not allowed" });
    return;
  }

  res.setHeader("Content-Type", "application/json; charset=utf-8");
  const parsed = await readJsonBody(req);
  if (!parsed.ok) {
    res.status(400).json({
      schema: "tandahbs-verify-receipt/v1",
      valid: false,
      approved: false,
      decision: "QUARANTINED",
      code: "ATTESTATION_MALFORMED",
      reasonCode: "ERR_INVALID_JSON",
      recoverable: false,
    });
    return;
  }

  const body = parsed.value && typeof parsed.value === "object" ? parsed.value : {};
  const dryRunBody = body.dryRun === true;
  const isDryRun = dryRunBody || dryRunQuery || dryRunHeader;
  
  const headerRaw = getHeaderValue(req, "x-tandahbs-attestation") || getHeaderValue(req, "x-tandahbs-receipt");
  const headerDecoded = headerRaw ? decodeAttestationHeader(headerRaw) : null;

  const rawAtt = body.attestation !== undefined ? body.attestation : headerDecoded;
  let attestation = rawAtt;
  let signature = body.signature;
  if (rawAtt && typeof rawAtt === "object" && rawAtt.message && typeof rawAtt.message === "object" && signature === undefined) {
    attestation = rawAtt.message;
    signature = rawAtt.signature;
  }

  // Hotfix EX2A: compute kvCmd first and attach to effDeps so handleRevokeMandate
  // and verifyAndReleaseX402Lease receive a working kvCmd even when deps is undefined.
  const kvCmd = (deps && deps.kvCmd) || createDualStateCmd();
  const effDeps = { ...(deps || {}), kvCmd };

  // R16: Covenant stage proof POST handler
  const covUrlObj = new URL(req.url, "http://localhost");
  const covMode = covUrlObj.searchParams.get("mode") || (body && body.mode);
  if (covMode === "stage_og_covenant_proof") {
  // Environment and sandbox validation FIRST (before any network calls)
  const reqEnv = String(body.environment || "production").toLowerCase();
  const sandboxHdr = String(req.headers?.["x-tanda-world-env"] || "").toLowerCase();
  
  if (reqEnv === "sandbox" && sandboxHdr !== "sandbox" && body.sandbox_dry_run !== true) {
    return res.status(422).json({ ok: false, error: "ERR_SANDBOX_HEADER_REQUIRED" });
  }

  // Support World ID v4/v3 responses array
  const firstResp = Array.isArray(body.responses) && body.responses.length > 0 ? body.responses[0] : null;
  const nullifierHash = body.nullifier_hash || body.nullifierHash || firstResp?.nullifier || (Array.isArray(firstResp?.session_nullifier) ? firstResp.session_nullifier[0] : null);
  const originPohNullifierHash = body.origin_poh_nullifier_hash || body.originPohNullifierHash || nullifierHash;

  // Validate externalNullifierHash and BN254 bounds
  const externalNullifierHash = body.external_nullifier_hash || body.externalNullifierHash || COVENANT_EXTERNAL_NULLIFIER_HASH;
  if (!externalNullifierHash || !nullifierHash || !originPohNullifierHash) {
    return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
  }

  try {
    const nullifierBigInt = BigInt(nullifierHash);
    const originPohBigInt = BigInt(originPohNullifierHash);
    
    if (nullifierBigInt <= 0n || nullifierBigInt >= BN254_SNARK_SCALAR_FIELD) {
      return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
    }
    if (originPohBigInt <= 0n || originPohBigInt >= BN254_SNARK_SCALAR_FIELD) {
      return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
    }
    
    // Validate hex64 format for cardSha256 and signalHash
    const cardSha256Regex = /^0x[0-9a-fA-F]{64}$/;
    const signalHashRegex = /^0x[0-9a-fA-F]{64}$/;
    
    if (body.card_sha256 && !cardSha256Regex.test(body.card_sha256)) {
      return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
    }
    if (body.signal_hash && !signalHashRegex.test(body.signal_hash)) {
      return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
    }
  } catch (e) {
    return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
  }

  // Selfie Check schema 11 handling
  const isSelfieSchema11 = Number(firstResp?.issuer_schema_id) === 11 || String(firstResp?.identifier || "").toLowerCase() === "selfie";
  const selfieSybilTelemetry = isSelfieSchema11 ? { 
    issuer_schema_id: 11, 
    integrity_bundle_version: body.integrity_bundle?.version ?? null, 
    sybil_score: typeof firstResp?.sybil_score === "number" ? firstResp.sybil_score : null,
    b5_orb_exclusive_preserved: true 
  } : null;

  if (isSelfieSchema11 && reqEnv !== "sandbox") {
    return res.status(422).json({ ok: false, error: "ERR_ORB_CREDENTIAL_REQUIRED", selfie_sybil_telemetry: selfieSybilTelemetry });
  }

  // Rail 1: Merkle proof verification (6-tuple ABI encoding)
  let rail1Ok = false;
  if (Array.isArray(body.proof) && body.proof.length === 8 && (body.root || body.merkle_root)) {
    try {
      const root = BigInt(body.root || body.merkle_root);
      const signalHash = BigInt(body.signal_hash || "0");
      const nullifierHashBigInt = BigInt(nullifierHash);
      const externalNullifierHashBigInt = BigInt(externalNullifierHash);
      const groupId = BigInt(body.group_id || "0");
      const proofArray = body.proof.map(p => BigInt(p));
      
      // ABI encode 6-tuple
      const abiCoder = new AbiCoder();
      const encodedTypes = ["uint256", "uint256", "uint256", "uint256", "uint256", "uint256[8]"];
      const encodedValues = [root, signalHash, nullifierHashBigInt, externalNullifierHashBigInt, groupId, proofArray];
      const calldata = "0x3bc778e3" + abiCoder.encode(encodedTypes, encodedValues).slice(2);
      
      // Call router via RPC
      if (deps.rpcCall) {
        await deps.rpcCall(COVENANT_WORLD_ID_ROUTER, calldata);
        rail1Ok = true;
      } else {
        const r = await fetch("https://worldchain-mainnet.g.alchemy.com/public", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "eth_call",
            params: [{ to: COVENANT_WORLD_ID_ROUTER, data: calldata }, "latest"]
          }),
          signal: AbortSignal.timeout(1500)
        });
        const j = await r.json();
        rail1Ok = !!(j && j.result);
      }
    } catch (e) {
      console.error("Rail 1 verification failed:", e.message);
    }
  }

  // Rail 2: Developer API passthrough (v4/v3 responses)
  let rail2Ok = false;
  let rpData = null;
  
  if (Array.isArray(body.responses) || body.protocol_version) {
    try {
      // Clone body, removing only sensitive fields - NEVER add verification_level or remap identifier
      const forwardBody = { ...body };
      delete forwardBody.mode;
      delete forwardBody.card_sha256;
      delete forwardBody.sandbox_dry_run;
      delete forwardBody.require_user_presence;
      
      const response = await fetch(`https://developer.world.org/api/v4/verify/${COVENANT_RP_ID}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(forwardBody),
        signal: AbortSignal.timeout(2000)
      });
      
      rpData = await response.json();
      rail2Ok = !!(rpData?.success === true || rpData?.ok === true);
    } catch (e) {
      console.error("Rail 2 verification failed:", e.message);
    }
  } else {
    // Legacy fallback
    try {
      const legacyBody = {
        nullifier_hash: nullifierHash,
        external_nullifier_hash: externalNullifierHash,
        action: body.action || "verify"
      };
      
      const response = await fetch(`https://developer.world.org/api/v4/verify/${COVENANT_RP_ID}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(legacyBody),
        signal: AbortSignal.timeout(2000)
      });
      
      rpData = await response.json();
      rail2Ok = !!(rpData?.success === true || rpData?.ok === true);
    } catch (e) {
      console.error("Legacy verification failed:", e.message);
    }
  }

  // User presence check
  if (rail2Ok && (body.require_user_presence === true || (rpData && "user_presence_completed" in rpData && body.require_user_presence !== false))) {
    if (rpData?.user_presence_completed !== true) {
      return res.status(422).json({ ok: false, error: "ERR_USER_PRESENCE_REQUIRED" });
    }
  }

  // Final validation: at least one rail must succeed
  if (!rail1Ok && !rail2Ok) {
    return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
  }

  // Compute initCodeHash and create2Address using direct ethers imports
  const creationBytes = Buffer.from(COVENANT_CREATION_CODE_B64, "base64");
  const ctorEncoded = new AbiCoder().encode(["address", "address", "uint256", "uint256"], [COVENANT_WLD_TOKEN, COVENANT_WORLD_ID_ROUTER, BigInt(originPohNullifierHash), BigInt(externalNullifierHash)]);
  const initCodeHash = keccak256(concat([creationBytes, ctorEncoded]));
  const create2Address = getCreate2Address(COVENANT_DEPLOYER, COVENANT_SALT, initCodeHash);
  const creationCodeKeccak256 = COVENANT_CREATION_CODE_KECCAK256;

  // Persist to KV only in non-sandbox environments with stateful ledger enabled
  if (reqEnv !== "sandbox" && hasStatefulLedgerEnv()) {
    const sessionId = firstResp?.session_id || body.session_id || null;
    let existingStaged = null;
    try {
      const stagedRaw = await kvCmd("GET", "og:covenant:staged:v1");
      const stagedVal = stagedRaw && typeof stagedRaw === "object" && !Array.isArray(stagedRaw) && "result" in stagedRaw ? stagedRaw.result : stagedRaw;
      if (typeof stagedVal === "string" && stagedVal.trim() !== "") {
        try { existingStaged = JSON.parse(stagedVal); } catch { existingStaged = null; }
      } else if (stagedVal && typeof stagedVal === "object" && !Array.isArray(stagedVal)) {
        existingStaged = stagedVal;
      }
    } catch { existingStaged = null; }
    if (existingStaged && body.force_restage !== true) {
      return res.status(200).json({
        ok: true,
        already_staged: true,
        nullifier_hash: existingStaged.nullifierHash ?? nullifierHash,
        external_nullifier_hash: existingStaged.externalNullifierHash ?? externalNullifierHash,
        origin_poh_nullifier_hash: existingStaged.originPohNullifierHash ?? originPohNullifierHash,
        environment: reqEnv,
        production_ledger_polluted: false,
        user_presence_completed: rpData?.user_presence_completed ?? null,
        selfie_sybil_telemetry: selfieSybilTelemetry,
        init_code_hash: initCodeHash,
        create2_address: existingStaged.create2_address ?? create2Address,
        creation_code_keccak256: creationCodeKeccak256,
        session_id: existingStaged.session_id ?? sessionId,
        jws: rpData?.jws || null
      });
    }
    await kvCmd("SET", "og:covenant:staged:v1", JSON.stringify({ nullifierHash, externalNullifierHash, originPohNullifierHash, create2_address: create2Address, session_id: sessionId, rail1Ok, rail2Ok, timestamp: Date.now() }));
  }

  // Return success response with all required fields
  return res.status(200).json({
    ok: true,
    nullifier_hash: nullifierHash,
    external_nullifier_hash: externalNullifierHash,
    origin_poh_nullifier_hash: originPohNullifierHash,
    environment: reqEnv,
    production_ledger_polluted: false,
    user_presence_completed: rpData?.user_presence_completed ?? null,
    selfie_sybil_telemetry: selfieSybilTelemetry,
    init_code_hash: initCodeHash,
    create2_address: create2Address,
    creation_code_keccak256: creationCodeKeccak256,
    jws: rpData?.jws || null
  });
}

// Cloud heartbeat tick backstop: zero-LLM authenticated stamping (POST handler)
  if (body.action === "cloud_heartbeat_tick") {
    const authHeader = getHeaderValue(req, "authorization");
    const bearerToken = authHeader && authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
    
    // Collect all non-empty trimmed candidate secrets
    const candidates = [
      process.env.CLOUD_HEARTBEAT_BEARER,
      process.env.CRON_SECRET,
      process.env.GRADER_CAPABILITY_SECRET
    ].filter(s => s && s.trim().length > 0).map(s => s.trim());
    
    if (!bearerToken || candidates.length === 0) {
      res.status(401).json({ ok: false, code: "ERR_UNAUTHORIZED_HEARTBEAT", message: "Missing or invalid Authorization header" });
      return;
    }
    
    // Timing-safe comparison using SHA-256 digest for each candidate
    const tokenDigest = createHash("sha256").update(bearerToken, "utf8").digest();
    let matched = false;
    
    for (const secret of candidates) {
      const secretDigest = createHash("sha256").update(secret, "utf8").digest();
      if (bearerToken.length === secret.length && timingSafeEqual(tokenDigest, secretDigest)) {
        matched = true;
        break;
      }
    }
    
    if (!matched) {
      res.status(401).json({ ok: false, code: "ERR_UNAUTHORIZED_HEARTBEAT", message: "Invalid bearer token" });
      return;
    }
    
    const nowSec = Math.floor(Date.now() / 1000);
    
    try {
      const cur = await kvCmd("GET", "omni:poller:heartbeat_epoch");
      let stamped = false;
      
      // Only stamp when missing or age > 360s
      if (!cur || nowSec - Number(cur) > 360) {
        await kvCmd("SET", "omni:poller:heartbeat_epoch", String(nowSec), "EX", 1200);
        stamped = true;
        
        // Update cache immediately
        globalThis.__tbHbCache = { val: String(nowSec), expiresAtMs: Date.now() + 30000, inflight: null };
      }
      
      const age_sec = cur ? nowSec - Number(cur) : null;
      res.status(200).json({ ok: true, stamped, age_sec, pii_bytes: 0, llm_tokens: 0 });
      return;
    } catch (err) {
      res.status(500).json({ ok: false, code: "ERR_KV_FAILURE", message: err.message });
      return;
    }
  }

  if (body.action === "revoke_mandate") {
    const r = await handleRevokeMandate(body, effDeps);
    res.status(r.httpStatus).json(r.payload);
    return;
  }

  // Handle release_lease action: must run BEFORE attestation check (standalone release has no attestation)
  if (body.action === "release_lease") {
    const rel = await verifyAndReleaseX402Lease(body, effDeps);
    if (rel.httpStatus !== 200) {
      res.status(rel.httpStatus).json(rel.payload);
      return;
    }

    const kvEvalRelease = effDeps.kvEval || (typeof kvCmd === "function" ? (lua, { keys, args }) => kvCmd("EVAL", lua, keys.length, ...keys, ...args) : undefined);

    await releaseCtslpSlice({ wallet: body.wallet, sponsorCommitment: body.sponsorCommitment, requestId: body.taskNonce, kvEval: kvEvalRelease, kvRem: effDeps.kvRem });
    await markLeaseRevoked(body.taskNonce, kvCmd);
    res.status(200).json(rel.payload);
    return;
  }

  if (!attestation) {
    res.setHeader("WWW-Authenticate", AUTH_CHALLENGE);
    res.setHeader("X-TandaHBS-Veto-Code", "ERR_MISSING_ATTESTATION");
    res.setHeader(X_TANDAHBS_CHALLENGE_HEADER, buildTandaHbsChallengeHeader({ reason_code: "ERR_MISSING_ATTESTATION" }));
    res.status(401).json({
      schema: "tandahbs-verify-receipt/v1",
      valid: false,
      approved: false,
      decision: "AUTH_REQUIRED",
      task_state: "auth-required",
      code: "ATTESTATION_REQUIRED",
      reasonCode: "ERR_MISSING_ATTESTATION",
      reason: "signed EIP-712 TrustAttestationV2 required",
      recoverable: true,
      quarantined: false,
      degraded: false,
      verifier_mcp_url: VERIFIER_MCP_URL,
      recovery_hint: COUNTERPARTY_RECOVERY_HINT,
    });
    return;
  }

  if (
    rawAtt &&
    typeof rawAtt === "object" &&
    (rawAtt.schema === "tandahbs-eip712-attestation/v3" || rawAtt.v1Hard) &&
    rawAtt.wallet === undefined
  ) {
    const v3 = verifyTrustAttestation(rawAtt);
    res.setHeader("X-TandaHBS-Degraded", "false");
    res.setHeader("X-TandaHBS-Quarantined", String(!v3.valid));
    if (v3.valid) {
      res.status(200).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: true,
        approved: true,
        decision: "APPROVED",
        envelopeSchema: "tandahbs-eip712-attestation/v3",
        recoveredAttester: v3.recovered_attester,
        attesterTier: v3.attester_tier,
        sealStatus: v3.seal_status,
        subject: v3.subject,
        bandId: v3.band_id,
        remainingTtlSec: v3.remaining_ttl_sec,
        quarantined: false,
        degraded: false,
      });
      return;
    }
    res.setHeader("X-TandaHBS-Veto-Code", "ERR_INVALID_SIGNATURE");
    res.setHeader(X_TANDAHBS_CHALLENGE_HEADER, buildTandaHbsChallengeHeader({ reason_code: "ERR_INVALID_SIGNATURE" }));
    res.status(403).json({
      schema: "tandahbs-verify-receipt/v1",
      valid: false,
      approved: false,
      decision: "QUARANTINED",
      code: "ATTESTATION_QUARANTINED",
      reasonCode: "ERR_INVALID_SIGNATURE",
      reasons: v3.reasons || [],
      recoverable: false,
      quarantined: true,
      degraded: false,
      verifier_mcp_url: VERIFIER_MCP_URL,
      recovery_hint: COUNTERPARTY_RECOVERY_HINT,
    });
    return;
  }


  const guard = getGuard(deps);
  const result = guard.verify(attestation, signature, {
    caller: body.caller,
    consumeNonce: body.consumeNonce,
    nowSec: deps && deps.nowSec,
  });

  if (result.httpStatus === 401) {
    res.setHeader("WWW-Authenticate", AUTH_CHALLENGE);
  }
  if (result.httpStatus === 401 || result.httpStatus === 403) {
    res.setHeader("X-TandaHBS-Veto-Code", toZeroPiiVetoCode(result.reasonCode, result.httpStatus));
    res.setHeader(X_TANDAHBS_CHALLENGE_HEADER, buildTandaHbsChallengeHeader({ reason_code: toZeroPiiVetoCode(result.reasonCode, result.httpStatus) }));
  }

  // Check for approved canonical TrustAttestationV2 with lease
  if (result.httpStatus === 200 && attestation.sponsorCommitment !== undefined && Number(attestation.leaseSliceUsdcMicros) > 0) {
    // Check if lease has been revoked
    if ((attestation.mandateNonce !== undefined || body.mandateNonce !== undefined) && await isMandateRevoked(attestation.sponsorCommitment, attestation.mandateNonce ?? body.mandateNonce, kvCmd)) {
      res.setHeader(X_TANDAHBS_CHALLENGE_HEADER, buildTandaHbsChallengeHeader({ reason_code: "ERR_MANDATE_REVOKED" }));
      res.status(403).json({ error: "ERR_MANDATE_REVOKED", message: "The sponsorship mandate has been revoked" });
      return;
    }
    const isRevoked = await isLeaseRevoked(attestation.taskNonce, kvCmd);
    
    if (isRevoked) {
      res.setHeader("X-TandaHBS-Veto-Code", "ERR_LEASE_ALREADY_RELEASED");
      res.setHeader(X_TANDAHBS_CHALLENGE_HEADER, buildTandaHbsChallengeHeader({ reason_code: "ERR_LEASE_ALREADY_RELEASED" }));
      res.setHeader("X-TandaHBS-Degraded", "false");
      res.setHeader("X-TandaHBS-Quarantined", "true");
      res.status(403).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: false,
        approved: false,
        decision: "QUARANTINED",
        code: "ERR_LEASE_ALREADY_RELEASED",
        reasonCode: "ERR_LEASE_ALREADY_RELEASED",
        recoverable: false,
        quarantined: true,
        degraded: false,
        verifier_mcp_url: VERIFIER_MCP_URL,
        recovery_hint: COUNTERPARTY_RECOVERY_HINT,
      });
      return;
    }

    // Compute capAvMicros from body or floor-derived band cap
    let capAvMicros;
    if (Number.isFinite(Number(body.capAvMicros))) {
      capAvMicros = Number(body.capAvMicros);
    } else {
      // Derive from verifiedFloorBp bands
      const floorBp = result.verifiedFloorBp || 0;
      if (floorBp < 2400) capAvMicros = 50e6;
      else if (floorBp < 4500) capAvMicros = 250e6;
      else if (floorBp < 6500) capAvMicros = 1500e6;
      else if (floorBp < 8500) capAvMicros = 5000e6;
      else capAvMicros = 15000e6;
    }

    // Dry-run: skip CTSLP mutation, return success with dryRun flag
    if (isDryRun) {
      res.setHeader("X-TandaHBS-Degraded", "false");
      res.setHeader("X-TandaHBS-Quarantined", "false");
      res.status(200).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: true,
        approved: true,
        decision: "ALLOW",
        code: "LEASE_ACTIVE",
        reasonCode: "OK_STANDING_VERIFIED",
        reason: "valid TrustAttestationV2 lease (dry-run, CTSLP mutation skipped)",
        recoverable: false,
        quarantined: false,
        degraded: false,
        dryRun: true,
        ctslpReservationSkipped: true,
        ctslpKvConfigured: hasStatefulLedgerEnv(),
        ctslpActiveDriver: getActiveStateDriver(),
        verifier_mcp_url: VERIFIER_MCP_URL,
      });
      return;
    }

    // Reserve CTSLP slice with fail-closed production KV default
    const kvRequiredDefault = deps && deps.kvRequired !== undefined ? Boolean(deps.kvRequired) : isProd;
    const ctslpResult = await reserveCtslpSlice({
      wallet: attestation.wallet,
      sponsorCommitment: attestation.sponsorCommitment,
      requestId: attestation.taskNonce,
      amountMicros: Number(attestation.leaseSliceUsdcMicros),
      capAvMicros,
      nowSec: deps?.nowSec,
      kvEval: effDeps.kvEval || createDualStateEval(),
      kvRequired: kvRequiredDefault,
    });

    if (!ctslpResult.ok) {
      res.setHeader("X-TandaHBS-Veto-Code", ctslpResult.code);
      res.setHeader("X-TandaHBS-Degraded", "true");
      res.setHeader("X-TandaHBS-Quarantined", "false");
      res.status(409).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: false,
        approved: false,
        decision: "DEGRADED",
        code: ctslpResult.code,
        reasonCode: ctslpResult.code,
        recoverable: true,
        degraded: true,
        quarantined: false,
        verifier_mcp_url: VERIFIER_MCP_URL,
      });
      return;
    }
  }

  res.setHeader("X-TandaHBS-Degraded", String(Boolean(result.degraded)));
  res.setHeader("X-TandaHBS-Quarantined", String(Boolean(result.quarantined)));

  const status = result.httpStatus;
  const out = Object.assign({}, result);
  delete out.httpStatus;
  
  // Attach verifier_mcp_url to all JSON responses
  out.verifier_mcp_url = VERIFIER_MCP_URL;
  
  res.status(status).json(out);
}