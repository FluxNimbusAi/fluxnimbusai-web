#!/usr/bin/env python3
"""R25 Card 1: FluxNimbusAi Web Stage-2 Disposition & Live Rescue edits."""
import sys, re
from pathlib import Path

ROOT = Path("C:/Users/dbvis/agent-bench/wt-flux/fnw-r25-stage2-rescue")

def edit_file(path, old, new, count=1):
    """Edit file in place with UTF-8 LF encoding, assert exact anchor count."""
    p = ROOT / path
    content = p.read_text(encoding="utf-8")
    
    # Normalize to LF for matching
    content_lf = content.replace('\r\n', '\n')
    
    # Count occurrences of old string
    actual_count = content_lf.count(old)
    assert actual_count == count, f"Anchor mismatch in {path}: expected {count}, found {actual_count}"
    
    # Replace and write back as UTF-8 LF
    new_content = content_lf.replace(old, new, count)
    with open(p, 'wb') as f:
        f.write(new_content.encode('utf-8'))
    
    print(f"Edited {path}")

# 1. Fix lib/dual_driver_state.js - listRecentHeartbeatAgentsJws ReferenceError
old_dd = r"""async function listRecentHeartbeatAgentsJws(limit = 100, windowSec = 86400) {
  limit = Math.min(100, Math.max(1, Number(limit) || 100));
  windowSec = Math.min(86400, Math.max(1, Number(windowSec) || 86400));

  const nowSec = Math.floor(Date.now() / 1000);
  const active_agents = [];
  let recent_24h_heartbeats = 0;

  for await (const { key, value } of kvList('dual-state/hb-agent/')) {
    if (!value || typeof value !== 'string') continue;

    let payload;
    try {
      const jwsText = value.trim();
      payload = await verifyStateJws(jwsText, secret, nowSec, { allowExpired: true });
    } catch (e) {
      continue;
    }

    if (!payload || payload.val == null) continue;
    if (!Number.isFinite(payload.iat)) continue;
    if (payload.iat < nowSec - windowSec || payload.iat > nowSec + 60) continue;

    recent_24h_heartbeats++;

    let parsed = payload.val;
    if (typeof parsed === 'string') {
      try {
        parsed = JSON.parse(parsed);
      } catch (e) {
        continue;
      }
    }

    if (!payload.exp || payload.exp > nowSec) {
      active_agents.push({ ...parsed, _exp: payload.exp, _iat: payload.iat });
    }
  }

  active_agents.sort((a, b) => (b._iat || 0) - (a._iat || 0));

  return {
    active_agents,
    active_15m_leases: active_agents.length,
    recent_24h_heartbeats
  };
}"""

new_dd = r"""async function listRecentHeartbeatAgentsJws(limit = 100, windowSec = 86400) {
  limit = Math.min(100, Math.max(1, Number(limit) || 100));
  windowSec = Math.min(86400, Math.max(1, Number(windowSec) || 86400));

  if (!hasSignedJwsBlobEnv()) return { active_agents: [], active_15m_leases: 0, recent_24h_heartbeats: 0 };
  const blobToken = process.env.BLOB_READ_WRITE_TOKEN;
  const secret = resolveSigningSecret();
  const nowSec = Math.floor(Date.now() / 1000);

  const blobs = await blobListAll("dual-state/hb-agent/", blobToken, { pageLimit: limit, maxPages: 20 });

  const active_agents = [];
  let recent_24h_heartbeats = 0;

  for (const b of blobs) {
    try {
      const dlUrl = (b.downloadUrl || b.url) + "?ts=" + Date.now();
      const getRes = await fetch(dlUrl, { headers: { "Cache-Control": "no-cache" }, signal: AbortSignal.timeout(2500) });
      if (!getRes.ok) continue;
      const jwsText = await getRes.text();
      const payload = verifyStateJws(jwsText, secret, nowSec, { allowExpired: true });
      if (!payload || payload.val == null) continue;
      if (!Number.isFinite(payload.iat)) continue;
      if (payload.iat < nowSec - windowSec || payload.iat > nowSec + 60) continue;

      recent_24h_heartbeats++;

      let parsed = payload.val;
      if (typeof parsed === 'string') {
        try {
          parsed = JSON.parse(parsed);
        } catch (e) {
          continue;
        }
      }

      if (!payload.exp || payload.exp > nowSec) {
        active_agents.push({ ...parsed, _exp: payload.exp, _iat: payload.iat });
      }
    } catch (_) {
      // skip tampered or expired
    }
  }

  active_agents.sort((a, b) => (b._iat || 0) - (a._iat || 0));

  return {
    active_agents: active_agents.slice(0, limit),
    active_15m_leases: active_agents.length,
    recent_24h_heartbeats
  };
}"""

edit_file("lib/dual_driver_state.js", old_dd, new_dd)

# 2. Add inspectChain480BillRescueLive to lib/p0_p1_diagnostics.js
old_p0 = r"""export function diagnoseManifestOrHeader(kind, payload) {"""

new_p0 = r"""export async function inspectChain480BillRescueLive({ billAddress, rpcUrl = "https://worldchain-mainnet.g.alchemy.com/public", fetchFn = globalThis.fetch, nowEpoch = null, timeoutMs = 2500 } = {}) {
  const result = {
    schema: P0_SCHEMA,
    bill_address: billAddress,
    address_valid: false,
    onchain_queried: false,
    has_contract_code: false,
    is_tandabill_v2_proxy: false,
    expires_at_unix: null,
    expires_at_utc: null,
    seconds_until_refund_expiry: null,
    refund_expired: null,
    escrow_balance_raw: null,
    settlement_initiated: null,
    token_address: null,
    refund_callable_now: null,
    countdown_human: null,
    rescue_portal_url: "https://tandabill.world/invite/?bill=" + (billAddress || ""),
    protocol_fee_bps: 0,
    standing_deduction: 0,
    keys_requested: false,
    pii_bytes: 0,
    error: null,
  };

  if (!billAddress || typeof billAddress !== "string" || !ADDRESS_RE.test(billAddress)) {
    result.error = "invalid_address_format";
    return Object.freeze(result);
  }
  result.address_valid = true;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    // eth_getCode to check if contract exists
    const codeRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getCode", params: [billAddress, "latest"] }),
      signal: controller.signal,
    });
    if (!codeRes.ok) throw new Error("rpc_unavailable");
    const codeData = await codeRes.json();
    if (codeData.error) throw new Error(codeData.error.message || "rpc_error");
    result.has_contract_code = Boolean(codeData.result && codeData.result !== "0x");

    // eth_call expiresAt() - selector 0x8622a689
    const expRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "eth_call", params: [{ to: billAddress, data: "0x8622a689" }, "latest"] }),
      signal: controller.signal,
    });
    if (expRes.ok) {
      const expData = await expRes.json();
      if (!expData.error && expData.result) {
        result.expires_at_unix = parseInt(expData.result, 16);
        result.expires_at_utc = new Date(result.expires_at_unix * 1000).toISOString();
        const now = nowEpoch !== null ? nowEpoch : Math.floor(Date.now() / 1000);
        result.seconds_until_refund_expiry = result.expires_at_unix - now;
        result.refund_expired = result.seconds_until_refund_expiry <= 0;
      }
    }

    // eth_call escrowBalance() - selector 0xe11e1b0c
    const balRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "eth_call", params: [{ to: billAddress, data: "0xe11e1b0c" }, "latest"] }),
      signal: controller.signal,
    });
    if (balRes.ok) {
      const balData = await balRes.json();
      if (!balData.error && balData.result) {
        result.escrow_balance_raw = parseInt(balData.result, 16);
      }
    }

    // eth_call settlementInitiated() - selector 0x29fd37b7
    const setRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "eth_call", params: [{ to: billAddress, data: "0x29fd37b7" }, "latest"] }),
      signal: controller.signal,
    });
    if (setRes.ok) {
      const setData = await setRes.json();
      if (!setData.error && setData.result) {
        result.settlement_initiated = Boolean(parseInt(setData.result, 16));
      }
    }

    // eth_call token() - selector 0xfc0c546a
    const tokRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "eth_call", params: [{ to: billAddress, data: "0xfc0c546a" }, "latest"] }),
      signal: controller.signal,
    });
    if (tokRes.ok) {
      const tokData = await tokRes.json();
      if (!tokData.error && tokData.result) {
        result.token_address = "0x" + tokData.result.slice(-40);
      }
    }

    // Check EIP-1167 proxy pattern for TandaBillV2
    if (billAddress.toLowerCase() === TANDABILL_V2_ADDRESS) {
      result.is_tandabill_v2_proxy = true;
    }

    // Compute refund_callable_now and countdown_human
    if (result.expires_at_unix !== null) {
      const now = nowEpoch !== null ? nowEpoch : Math.floor(Date.now() / 1000);
      result.refund_callable_now = result.seconds_until_refund_expiry <= 0;
      const remaining = Math.max(0, result.seconds_until_refund_expiry);
      const days = Math.floor(remaining / 86400);
      const hours = Math.floor((remaining % 86400) / 3600);
      const minutes = Math.floor((remaining % 3600) / 60);
      result.countdown_human = days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${minutes}m` : `${minutes}m`;
    }

    result.onchain_queried = true;
  } catch (err) {
    result.error = "rpc_unavailable";
    result.onchain_queried = false;
  } finally {
    clearTimeout(timeoutId);
  }

  return Object.freeze(result);
}

export function diagnoseManifestOrHeader(kind, payload) {"""

edit_file("lib/p0_p1_diagnostics.js", old_p0, new_p0)

# 3. Edit api/contributions.js - multiple changes
# 3a. Import inspectChain480BillRescueLive
old_import = r"""import { inspectChain480BillRescue, diagnoseManifestOrHeader } from "../lib/p0_p1_diagnostics.js";"""
new_import = r"""import { inspectChain480BillRescue, inspectChain480BillRescueLive, diagnoseManifestOrHeader } from "../lib/p0_p1_diagnostics.js";"""
edit_file("api/contributions.js", old_import, new_import)

# 3b. Add _stage2DispositionIndex Map and clear in resetContributionsForTests
old_reset = r"""export function resetContributionsForTests() {
  _contribRecords.clear();
  _contribCallerMap.clear();
  _contribIpMap.clear();
  _stage1VerdictIndex.clear();
  _stage1PendingIndex.clear();"""

new_reset = r"""export function resetContributionsForTests() {
  _contribRecords.clear();
  _contribCallerMap.clear();
  _contribIpMap.clear();
  _stage1VerdictIndex.clear();
  _stage1PendingIndex.clear();
  _stage2DispositionIndex.clear();"""

edit_file("api/contributions.js", old_reset, new_reset)

# 3c. Add _stage2DispositionIndex declaration after _stage1PendingIndex
old_decl = r"""const _stage1VerdictIndex = new Map(); // kidLower -> canonicalVerdict
const _stage1PendingIndex = new Map(); // kzn_id -> { leaf_origin, ... }"""

new_decl = r"""const _stage1VerdictIndex = new Map(); // kidLower -> canonicalVerdict
const _stage1PendingIndex = new Map(); // kzn_id -> { leaf_origin, ... }
const _stage2DispositionIndex = new Map(); // kidLower -> canonicalDisposition"""

edit_file("api/contributions.js", old_decl, new_decl)

print("Stage 1 edits complete.")
