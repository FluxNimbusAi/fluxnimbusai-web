// Behavioral AI Model-Extraction & Sybil-Grid Shield for TandaHBS Confidential IP.
// Zero external dependencies, bounded LRU/TTL memory, secret-free telemetry.
// Protects /api/wallet-behavior and /api/mcp against distributed multi-IP hyperplane
// equation-solving, synthetic/sequential address sweeps, and pivot-comparison boundary hunting.

import { createHash, createHmac } from "node:crypto";

export const SHIELD_THRESHOLDS = Object.freeze({
  GRADIENT_MASK_MIN: 55,
  BLOCK_MIN: 85,
});

const SLIDING_WINDOW_MS = 10 * 60 * 1000;
const GLOBAL_WINDOW_MS = 5 * 60 * 1000;
const BURST_WINDOW_MS = 60 * 1000;
const PIVOT_TTL_MS = 10 * 60 * 1000;

const MAX_IP_BUCKETS = 2048;
const MAX_EVENTS_PER_IP = 48;
const MAX_GLOBAL_EVENTS = 512;
const MAX_PIVOT_KEYS = 512;
const MAX_PEERS_PER_PIVOT = 32;
const MAX_THREAT_EVENTS = 64;
const SEQUENTIAL_STEP_MAX = 256n;

const ADDRESS_LOWER_RE = /^0x[0-9a-f]{40}$/;

// Canonical protocol contracts, token addresses, and public showcase fixtures
// exempted from static synthetic-nibble penalties (e.g. Permit2 0x000000000022...).
export const CANONICAL_EXEMPT_ADDRESSES = Object.freeze(
  new Set([
    "0x720febe8d0856ac74f2c191e4a3ee6130faea0b6", // Chain-480 Router
    "0x0eb13774afc2583bb75126a8f7edbd53b9eb3691", // Chain-480 Factory
    "0x783661cb862b5044ad9f0be8a4afb4e91041d95a", // Chain-480 Implementation
    "0x000000000022d473030f116ddee9f6b43ac78ba3", // Canonical Permit2
    "0x79a02482a880bce3f13e09da970dc34db4cd24d1", // USDC (World Chain 480)
    "0x2cfc85d8e48f8eab294be644d9e25c3030863003", // WLD (World Chain 480)
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", // USDC (Ethereum)
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", // USDC (Base)
    "0xaf88d065e77c8cc2239327c5edb3a432268e5831", // USDC (Arbitrum)
    "0x0b2c639c533813f4aa9d7837caf62653d097ff85", // USDC (OP Mainnet)
    "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", // USDC (Polygon)
    "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8", // Founder Neutrality Wallet
    "0x07fbbf42c9ab4c400932ff46ae6565f3d92f2142", // Quarantined Dust Contract
    "0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe", // D1 Refunded Bill Fixture
    "0x2cf606f6ca5a5159816ac3c55eed64c672e54a1b", // Default Showcase (@builder)
    "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", // Public Multi-Chain Preset
    "0x7ea61cafc89b90b70d99380153037ce21b8fb20c", // Public World Preset (@samaltman)
    "0xb94da2a9cf4aee2be9efa8bfe8a6e781576154c5", // MCP Discovery Fixture
  ]),
);

const _perIpWindows = new Map();
const _globalStream = [];
const _pivotWindow = new Map();
const _recentThreatEvents = [];

let _startedUtc = new Date().toISOString();
let _totalEvaluated = 0;
let _cleanCount = 0;
let _gradientMaskedCount = 0;
let _blockedCount = 0;

function isValidIpv4Octets(dotted) {
  const parts = dotted.split(".");
  if (parts.length !== 4) return null;
  const nums = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums.join(".");
}

export function normalizeClientIpToSubnet(rawIp) {
  let s = String(rawIp ?? "").trim();
  if (!s) return "anon";

  let hadIpPrefix = false;
  if (s.toLowerCase().startsWith("ip:")) {
    hadIpPrefix = true;
    s = s.slice(3).trim();
    if (!s) return "anon";
  }

  // Strip [ipv6]:port brackets if present
  if (s.startsWith("[")) {
    const closeIdx = s.indexOf("]");
    if (closeIdx > 1) {
      s = s.slice(1, closeIdx);
    }
  }
  // Strip IPv6 zone index (%eth0)
  const pctIdx = s.indexOf("%");
  if (pctIdx !== -1) {
    s = s.slice(0, pctIdx).trim();
  }
  if (!s) return "anon";

  // Strip ::ffff: IPv4-mapped prefix (dotted quad)
  const v4MappedMatch = /^(?:0*:){0,5}0*ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(s) ||
    /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(s);
  if (v4MappedMatch) {
    const cleanV4 = isValidIpv4Octets(v4MappedMatch[1]);
    if (cleanV4) return `v4:${cleanV4}`;
  }

  // Plain IPv4 (with optional :port)
  const plainV4Match = /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?$/.exec(s);
  if (plainV4Match) {
    const cleanV4 = isValidIpv4Octets(plainV4Match[1]);
    if (cleanV4) return `v4:${cleanV4}`;
  }

  // IPv6 parse & /64 network prefix normalization
  if (s.includes(":")) {
    const lower = s.toLowerCase();
    const dblParts = lower.split("::");
    if (dblParts.length <= 2) {
      const leftRaw = dblParts[0] ? dblParts[0].split(":") : [];
      const rightRaw = dblParts.length === 2 && dblParts[1] ? dblParts[1].split(":") : [];

      // Handle embedded trailing IPv4 in IPv6 (e.g. ::ffff:192.0.2.1 or 64:ff9b::192.0.2.1)
      const tailSource = dblParts.length === 2 ? rightRaw : leftRaw;
      if (tailSource.length > 0 && tailSource[tailSource.length - 1].includes(".")) {
        const cleanEmbeddedV4 = isValidIpv4Octets(tailSource[tailSource.length - 1]);
        if (cleanEmbeddedV4) {
          const octs = cleanEmbeddedV4.split(".").map(Number);
          tailSource.pop();
          tailSource.push(((octs[0] << 8) | octs[1]).toString(16));
          tailSource.push(((octs[2] << 8) | octs[3]).toString(16));
        }
      }

      const validHexGroup = (g) => /^[0-9a-f]{1,4}$/.test(g);
      if (leftRaw.every(validHexGroup) && rightRaw.every(validHexGroup)) {
        const missing = 8 - (leftRaw.length + rightRaw.length);
        const validCount = dblParts.length === 2 ? missing >= 1 : missing === 0;
        if (validCount) {
          const full = [
            ...leftRaw.map((g) => g.padStart(4, "0")),
            ...(dblParts.length === 2 ? Array(missing).fill("0000") : []),
            ...rightRaw.map((g) => g.padStart(4, "0")),
          ];
          if (full.length === 8) {
            // Hex-encoded IPv4-mapped IPv6 (0000:0000:0000:0000:0000:ffff:xxxx:yyyy)
            if (
              full[0] === "0000" &&
              full[1] === "0000" &&
              full[2] === "0000" &&
              full[3] === "0000" &&
              full[4] === "0000" &&
              full[5] === "ffff"
            ) {
              const hi = parseInt(full[6], 16);
              const lo = parseInt(full[7], 16);
              return `v4:${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
            }
            return `v6:${full.slice(0, 4).join(":")}::/64`;
          }
        }
      }
    }
  }

  return hadIpPrefix ? `ip:${s}` : s;
}

function hashIpBucket(rawIpKey) {
  const token = normalizeClientIpToSubnet(rawIpKey);
  const digest = createHash("sha256").update(`cso-hbs-ip:${token}`).digest("hex");
  return {
    bucket: digest.slice(0, 16),
    prefix: digest.slice(0, 8),
  };
}

function normalizeTargetToken(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (!s) return "";
  if (ADDRESS_LOWER_RE.test(s)) return s;
  if (s.startsWith("u:")) return s.slice(0, 40);
  if (s.startsWith("@")) return `u:${s.replace(/^@+/, "").slice(0, 32)}`;
  return s.slice(0, 48);
}

function absBigIntDiff(a, b) {
  return a >= b ? a - b : b - a;
}

export function analyzeAddressEntropy(rawTarget) {
  const lower = normalizeTargetToken(rawTarget);
  if (!ADDRESS_LOWER_RE.test(lower)) {
    return {
      lower,
      addrBig: null,
      isExempt: false,
      isSynthetic: false,
      staticScore: 0,
      reasons: [],
    };
  }

  const addrBig = BigInt(lower);
  if (CANONICAL_EXEMPT_ADDRESSES.has(lower)) {
    return {
      lower,
      addrBig,
      isExempt: true,
      isSynthetic: false,
      staticScore: 0,
      reasons: [],
    };
  }

  const hex = lower.slice(2);
  const reasons = [];
  let score = 0;

  if (/^0{6,}|0{6,}$/.test(hex)) {
    score += 18;
    reasons.push("zero_padding_run");
  }
  if (/(.)\1{7,}/.test(hex)) {
    if (score === 0) score += 18;
    else score += 4;
    reasons.push("repeated_nibble_run");
  }
  if (/^([0-9a-f]{2,4})\1{4,}/.test(hex)) {
    if (score === 0) score += 16;
    else score += 4;
    reasons.push("periodic_hex_motif");
  }

  const counts = new Map();
  let maxCount = 0;
  for (let i = 0; i < hex.length; i += 1) {
    const ch = hex[i];
    const c = (counts.get(ch) || 0) + 1;
    counts.set(ch, c);
    if (c > maxCount) maxCount = c;
  }

  let shannon = 0;
  for (const c of counts.values()) {
    const p = c / hex.length;
    shannon -= p * Math.log2(p);
  }

  if (shannon < 2.25 || counts.size <= 5 || maxCount >= 20) {
    score += score > 0 ? 4 : 16;
    reasons.push("low_nibble_entropy");
  }

  const staticScore = Math.min(22, score);
  return {
    lower,
    addrBig,
    isExempt: false,
    isSynthetic: staticScore > 0,
    staticScore,
    reasons,
  };
}

function pruneGlobalStream(now) {
  while (_globalStream.length > 0 && now - _globalStream[0].ts > GLOBAL_WINDOW_MS) {
    _globalStream.shift();
  }
  if (_globalStream.length > MAX_GLOBAL_EVENTS) {
    _globalStream.splice(0, _globalStream.length - MAX_GLOBAL_EVENTS);
  }
}

function getAndPruneIpEvents(ipBucket, now) {
  const existing = _perIpWindows.get(ipBucket);
  if (!existing) return [];
  const active = existing.filter((ev) => now - ev.ts <= SLIDING_WINDOW_MS);
  _perIpWindows.delete(ipBucket);
  if (active.length > 0) {
    _perIpWindows.set(ipBucket, active.slice(-MAX_EVENTS_PER_IP));
  }
  return active;
}

function writeIpEvents(ipBucket, events) {
  if (_perIpWindows.has(ipBucket)) {
    _perIpWindows.delete(ipBucket);
  } else if (_perIpWindows.size >= MAX_IP_BUCKETS) {
    const oldestKey = _perIpWindows.keys().next().value;
    if (oldestKey !== undefined) _perIpWindows.delete(oldestKey);
  }
  _perIpWindows.set(ipBucket, events.slice(-MAX_EVENTS_PER_IP));
}

function recordPivotPair(addrA, addrB, ipBucket, now, shouldRecord) {
  if (!addrA || !addrB || addrA === addrB) return 0;

  const inspectPeers = (pivot, peer) => {
    const peerMap = _pivotWindow.get(pivot);
    const activeMap = new Map();
    if (peerMap) {
      for (const [k, meta] of peerMap.entries()) {
        if (now - meta.ts <= PIVOT_TTL_MS) {
          activeMap.set(k, meta);
        }
      }
    }
    const prospectiveCount = activeMap.has(peer) ? activeMap.size : activeMap.size + 1;
    if (shouldRecord) {
      if (!activeMap.has(peer) && activeMap.size >= MAX_PEERS_PER_PIVOT) {
        const oldestPeer = activeMap.keys().next().value;
        if (oldestPeer !== undefined) activeMap.delete(oldestPeer);
      }
      activeMap.set(peer, { ts: now, ipBucket });
      if (_pivotWindow.has(pivot)) {
        _pivotWindow.delete(pivot);
      } else if (_pivotWindow.size >= MAX_PIVOT_KEYS) {
        const oldestPivot = _pivotWindow.keys().next().value;
        if (oldestPivot !== undefined) _pivotWindow.delete(oldestPivot);
      }
      _pivotWindow.set(pivot, activeMap);
    }
    return prospectiveCount;
  };

  const fanA = inspectPeers(addrA, addrB);
  const fanB = inspectPeers(addrB, addrA);
  return Math.max(fanA, fanB);
}

const PIVOT_SLIDING_WINDOW_EVENTS = 8;

function detectImplicitAlternatingPivot(ipEvents, currentTarget, ipBucket, now, shouldRecord) {
  if (!currentTarget || ipEvents.length < 2) return 0;
  const recent = ipEvents.slice(-PIVOT_SLIDING_WINDOW_EVENTS);
  let fanout = 0;

  // Case A: currentTarget revisits a prior target in the W=8 window with >= 1 distinct intervening peer
  // (covers 2-cycle A -> B1 -> A, 3-cycle A -> B1 -> B2 -> A, and up to W-cycle interleaving).
  let latestPriorIdx = -1;
  for (let i = recent.length - 1; i >= 0; i -= 1) {
    if (recent[i]?.target === currentTarget) {
      latestPriorIdx = i;
      break;
    }
  }
  if (latestPriorIdx !== -1) {
    const betweenPeers = new Set();
    for (let j = latestPriorIdx + 1; j < recent.length; j += 1) {
      const t = recent[j]?.target;
      if (t && t !== currentTarget) betweenPeers.add(t);
    }
    for (const peer of betweenPeers) {
      fanout = Math.max(fanout, recordPivotPair(currentTarget, peer, ipBucket, now, shouldRecord));
    }
  }

  // Case B: currentTarget is a new peer immediately following an established alternating pivot A
  // that appeared >= 2 times in the W=8 window with at least one distinct intervening target.
  const indicesByTarget = new Map();
  for (let i = 0; i < recent.length; i += 1) {
    const t = recent[i]?.target;
    if (!t || t === currentTarget) continue;
    const arr = indicesByTarget.get(t) || [];
    arr.push(i);
    indicesByTarget.set(t, arr);
  }
  for (const [candidatePivot, idxs] of indicesByTarget.entries()) {
    if (idxs.length < 2) continue;
    const firstIdx = idxs[0];
    const lastIdx = idxs[idxs.length - 1];
    let hasDistinctIntervening = false;
    const priorInterveningPeers = new Set();
    for (let j = firstIdx + 1; j < lastIdx; j += 1) {
      const mid = recent[j]?.target;
      if (mid && mid !== candidatePivot) {
        hasDistinctIntervening = true;
        priorInterveningPeers.add(mid);
      }
    }
    if (hasDistinctIntervening) {
      for (const p of priorInterveningPeers) {
        fanout = Math.max(fanout, recordPivotPair(candidatePivot, p, ipBucket, now, shouldRecord));
      }
      fanout = Math.max(
        fanout,
        recordPivotPair(candidatePivot, currentTarget, ipBucket, now, shouldRecord),
      );
    }
  }

  return fanout;
}

function computeSequentialMetrics(analyses, ipEvents, globalBurstEvents, shouldRecord) {
  let isCurrentIpStep = false;
  let isCurrentGlobalStep = false;
  const matchedGlobalTargets = new Set();

  for (const item of analyses) {
    if (item.addrBig === null) continue;
    for (const ev of ipEvents) {
      if (ev.addrBig !== null && ev.target !== item.lower) {
        const diff = absBigIntDiff(item.addrBig, ev.addrBig);
        if (diff > 0n && diff <= SEQUENTIAL_STEP_MAX) {
          isCurrentIpStep = true;
          if (shouldRecord) ev.isSequential = true;
        }
      }
    }
    for (const ev of globalBurstEvents) {
      if (ev.addrBig !== null && ev.target !== item.lower) {
        const diff = absBigIntDiff(item.addrBig, ev.addrBig);
        if (diff > 0n && diff <= SEQUENTIAL_STEP_MAX) {
          isCurrentGlobalStep = true;
          matchedGlobalTargets.add(ev.target);
          if (shouldRecord) ev.isSequential = true;
        }
      }
    }
  }

  let ipSeqSteps = 0;
  if (isCurrentIpStep) {
    const seqTargets = new Set();
    for (const ev of ipEvents) {
      if (ev.isSequential) seqTargets.add(ev.target);
    }
    // At least 1 step when matching a predecessor; grows with distinct sequential targets
    ipSeqSteps = Math.max(1, seqTargets.size);
    // Note: if anchor was just marked sequential above, seqTargets includes anchor (size 1 => 1 step;
    // on 3rd sequential address A1, A2, A3 => A1 & A2 are in seqTargets => size 2 => 2 steps!).
  }

  let globalSeqSteps = 0;
  if (isCurrentGlobalStep) {
    const globalSeqTargets = new Set(matchedGlobalTargets);
    for (const ev of globalBurstEvents) {
      if (ev.isSequential) globalSeqTargets.add(ev.target);
    }
    globalSeqSteps = Math.max(1, globalSeqTargets.size);
  }

  return {
    isSequential: isCurrentIpStep || isCurrentGlobalStep,
    ipSeqSteps,
    globalSeqSteps,
    seqSteps: Math.max(ipSeqSteps, globalSeqSteps),
  };
}

function evaluateCore(ctx = {}) {
  const now = typeof ctx.now === "number" && Number.isFinite(ctx.now) ? ctx.now : Date.now();
  const shouldRecord = ctx.record !== false && ctx.dryRun !== true;
  const operation = String(ctx.operation || "check_wallet").toLowerCase();
  const source = String(ctx.source || "api").toLowerCase();
  const isZeroActivity = ctx.isZeroActivity === true;
  const { bucket: ipBucket, prefix: ipHashPrefix } = hashIpBucket(ctx.ipKey);

  pruneGlobalStream(now);
  const ipEvents = getAndPruneIpEvents(ipBucket, now);
  const globalBurstEvents = _globalStream.filter((ev) => now - ev.ts <= BURST_WINDOW_MS);

  const primaryAnalysis = analyzeAddressEntropy(ctx.target);
  const peerAnalysis = ctx.peerTarget ? analyzeAddressEntropy(ctx.peerTarget) : null;
  const analyses = peerAnalysis && peerAnalysis.lower && peerAnalysis.lower !== primaryAnalysis.lower
    ? [primaryAnalysis, peerAnalysis]
    : [primaryAnalysis];

  const signals = [];

  // --- Feature 1: Synthetic / Low-Entropy Target & Sequential Arithmetic Stepping ---
  const staticScore = analyses.reduce((mx, a) => Math.max(mx, a.staticScore), 0);
  const isSynthetic = staticScore > 0;
  if (isSynthetic) {
    signals.push("synthetic_low_entropy_target");
  }

  const { isSequential, seqSteps, globalSeqSteps } = computeSequentialMetrics(
    analyses,
    ipEvents,
    globalBurstEvents,
    shouldRecord,
  );
  let seqScore = 0;
  if (seqSteps === 1) seqScore = 14;
  else if (seqSteps === 2) seqScore = 22;
  else if (seqSteps === 3) seqScore = 26;
  else if (seqSteps >= 4) seqScore = 28;
  if (isSequential) {
    signals.push("sequential_arithmetic_stepping");
  }
  const f1 = Math.min(38, staticScore + seqScore);

  // --- Feature 3: Comparison-Oracle Boundary Hunting ---
  let pivotFanout = 0;
  if (operation === "compare_wallets" && peerAnalysis && primaryAnalysis.lower && peerAnalysis.lower) {
    pivotFanout = recordPivotPair(
      primaryAnalysis.lower,
      peerAnalysis.lower,
      ipBucket,
      now,
      shouldRecord,
    );
  } else if (primaryAnalysis.lower) {
    pivotFanout = detectImplicitAlternatingPivot(
      ipEvents,
      primaryAnalysis.lower,
      ipBucket,
      now,
      shouldRecord,
    );
  }

  let f3 = 0;
  if (pivotFanout === 2) f3 = 26;
  else if (pivotFanout === 3) f3 = 44;
  else if (pivotFanout === 4) f3 = 58;
  else if (pivotFanout >= 5) f3 = 72;
  if (pivotFanout >= 2) {
    signals.push("comparison_pivot_hunting");
  }

  // Record current target(s) into per-IP and global windows before computing burst & cross-IP aggregates
  const nextIpEvents = [...ipEvents];
  for (const item of analyses) {
    if (!item.lower) continue;
    const ev = {
      ts: now,
      ipBucket,
      target: item.lower,
      addrBig: item.addrBig,
      isSynthetic: item.isSynthetic,
      isSequential,
      isZeroActivity,
      operation,
    };
    nextIpEvents.push(ev);
    if (shouldRecord) {
      _globalStream.push(ev);
    }
  }
  if (shouldRecord) {
    writeIpEvents(ipBucket, nextIpEvents);
    pruneGlobalStream(now);
  }

  // --- Feature 2: Cross-IP Coordinated Grid Sweep Detection ---
  const currentIsProbe = isSynthetic || isSequential || isZeroActivity;
  const activeBurst = shouldRecord
    ? _globalStream.filter((ev) => now - ev.ts <= BURST_WINDOW_MS)
    : [
        ...globalBurstEvents,
        ...analyses
          .filter((a) => Boolean(a.lower))
          .map((a) => ({
            ts: now,
            ipBucket,
            target: a.lower,
            addrBig: a.addrBig,
            isSynthetic: a.isSynthetic,
            isSequential,
            isZeroActivity,
            operation,
          })),
      ];

  const probeIpSet = new Set();
  const zeroActivityIpSet = new Set();
  const globalNonExemptTargets = new Set();
  const globalNonExemptIps = new Set();
  for (const ev of activeBurst) {
    if (ev.isSynthetic || ev.isSequential || ev.isZeroActivity) {
      probeIpSet.add(ev.ipBucket);
    }
    if (ev.isZeroActivity) {
      zeroActivityIpSet.add(ev.ipBucket);
    }
    if (ev.target && !CANONICAL_EXEMPT_ADDRESSES.has(ev.target)) {
      globalNonExemptTargets.add(ev.target);
      globalNonExemptIps.add(ev.ipBucket);
    }
  }

  let f2 = 0;
  const distinctProbeIps = probeIpSet.size;
  const distinctZeroIps = zeroActivityIpSet.size;
  if (currentIsProbe && distinctProbeIps >= 2) {
    if (distinctProbeIps === 2) f2 = 18;
    else if (distinctProbeIps === 3) f2 = 30;
    else if (distinctProbeIps === 4) f2 = 42;
    else if (distinctProbeIps === 5) f2 = 50;
    else f2 = 56;

    if (distinctProbeIps >= 3 && globalSeqSteps >= 2) {
      f2 += 6;
    }
    if (isZeroActivity && distinctZeroIps >= 4) {
      f2 += distinctZeroIps >= 6 ? 30 : 16;
    }
    f2 = Math.min(86, f2);
    signals.push("cross_ip_grid_sweep");
  }

  // Global isolate high-velocity extraction protection (blocks multi-subnet real-wallet hyperplane scraping):
  const isAuthenticatedCaller = ctx.isAuthenticated === true;
  if (
    !isAuthenticatedCaller &&
    !primaryAnalysis.isExempt &&
    (globalNonExemptTargets.size >= 36 ||
      (globalNonExemptTargets.size >= 24 && globalNonExemptIps.size >= 4))
  ) {
    f2 = Math.max(f2, 58);
    signals.push("global_high_velocity_extraction");
  }

  // --- Feature 4: Rapid Distinct-Target Velocity ---
  const ipBurstEvents = nextIpEvents.filter((ev) => now - ev.ts <= BURST_WINDOW_MS);
  const totalInBurst = ipBurstEvents.length;
  const uniqueTargetsInBurst = new Set(ipBurstEvents.map((ev) => ev.target)).size;
  const uniqueRatio = totalInBurst > 0 ? uniqueTargetsInBurst / totalInBurst : 0;

  let f4 = 0;
  if (uniqueTargetsInBurst >= 3 && uniqueRatio >= 0.65) {
    if (uniqueTargetsInBurst === 3) f4 = 6;
    else if (uniqueTargetsInBurst === 4) f4 = 10;
    else if (uniqueTargetsInBurst <= 7) f4 = 18;
    else if (uniqueTargetsInBurst <= 16) f4 = 24;
    else if (uniqueTargetsInBurst <= 19) f4 = 30;
    else f4 = 48;
    if (f4 >= 18) {
      signals.push("rapid_distinct_target_velocity");
    }
  }

  const anomalyScore = Math.max(0, Math.min(100, Math.round(f1 + f2 + f3 + f4)));
  const tier =
    anomalyScore >= SHIELD_THRESHOLDS.BLOCK_MIN
      ? "blocked"
      : anomalyScore >= SHIELD_THRESHOLDS.GRADIENT_MASK_MIN
        ? "gradient_masked"
        : "clean";

  return {
    anomalyScore,
    tier,
    gradientMasked: tier === "gradient_masked",
    blocked: tier === "blocked",
    signals,
    ipHashPrefix,
    operation,
    source,
    now,
  };
}

export function scoreExtractionAnomaly(ctx = {}) {
  return evaluateCore(ctx).anomalyScore;
}

function recordThreatEvent(decision) {
  const evt = {
    tag: "[CSO-HBS-SHIELD]",
    tsUtc: new Date(decision.now).toISOString(),
    tier: decision.tier,
    anomalyScore: decision.anomalyScore,
    ipHashPrefix: decision.ipHashPrefix,
    operation: decision.operation,
    source: decision.source,
    signals: [...decision.signals],
    message: `[CSO-HBS-SHIELD] Blocked model-extraction probe (score=${decision.anomalyScore}, ip=sha256:${decision.ipHashPrefix})`,
  };
  if (_recentThreatEvents.length >= MAX_THREAT_EVENTS) {
    _recentThreatEvents.shift();
  }
  _recentThreatEvents.push(evt);
  if (typeof process !== "undefined" && process.env?.VERCEL === "1") {
    console.warn(evt.message);
  }
}

export function evaluateExtractionShield(ctx = {}) {
  const decision = evaluateCore(ctx);
  if (ctx.record !== false && ctx.dryRun !== true) {
    _totalEvaluated += 1;
    if (decision.tier === "blocked") {
      _blockedCount += 1;
      recordThreatEvent(decision);
    } else if (decision.tier === "gradient_masked") {
      _gradientMaskedCount += 1;
    } else {
      _cleanCount += 1;
    }
  }
  return decision;
}

export function linkResolvedComparisonPair(addrA, addrB, ipKey, now = Date.now()) {
  const normA = normalizeTargetToken(addrA);
  const normB = normalizeTargetToken(addrB);
  if (!normA || !normB || normA === normB) return 0;
  const { bucket: ipBucket } = hashIpBucket(ipKey);
  return recordPivotPair(normA, normB, ipBucket, now, true);
}

export function recordTargetActivityOutcome({
  ipKey,
  target,
  isZeroActivity = false,
  preDecision = null,
  operation = "check_wallet",
  source = "api",
  now = Date.now(),
} = {}) {
  if (!isZeroActivity) return preDecision;
  const lower = normalizeTargetToken(target);
  if (!lower) return preDecision;
  const { bucket: ipBucket, prefix: ipHashPrefix } = hashIpBucket(ipKey);

  const ipEvents = _perIpWindows.get(ipBucket);
  if (ipEvents) {
    for (let i = ipEvents.length - 1; i >= 0; i -= 1) {
      if (ipEvents[i].target === lower && now - ipEvents[i].ts <= BURST_WINDOW_MS) {
        ipEvents[i].isZeroActivity = true;
        break;
      }
    }
  }
  for (let i = _globalStream.length - 1; i >= 0; i -= 1) {
    if (
      _globalStream[i].ipBucket === ipBucket &&
      _globalStream[i].target === lower &&
      now - _globalStream[i].ts <= BURST_WINDOW_MS
    ) {
      _globalStream[i].isZeroActivity = true;
      break;
    }
  }

  // Check if coordinated cross-IP zero-activity sweep crossed threshold post-scan
  const activeBurst = _globalStream.filter((ev) => now - ev.ts <= BURST_WINDOW_MS);
  const zeroIpSet = new Set();
  for (const ev of activeBurst) {
    if (ev.isZeroActivity) zeroIpSet.add(ev.ipBucket);
  }
  if (zeroIpSet.size < 4) return preDecision;

  let postScore = Math.max(
    preDecision?.anomalyScore || 0,
    zeroIpSet.size >= 6 ? 88 : zeroIpSet.size === 5 ? 68 : 58,
  );
  postScore = Math.min(100, postScore);
  const postTier =
    postScore >= SHIELD_THRESHOLDS.BLOCK_MIN
      ? "blocked"
      : postScore >= SHIELD_THRESHOLDS.GRADIENT_MASK_MIN
        ? "gradient_masked"
        : "clean";

  const prevTier = preDecision?.tier || "clean";
  if (postTier === prevTier) return preDecision;

  const mergedSignals = Array.from(
    new Set([...(preDecision?.signals || []), "cross_ip_zero_activity_sweep"]),
  );
  const upgraded = {
    anomalyScore: postScore,
    tier: postTier,
    gradientMasked: postTier === "gradient_masked",
    blocked: postTier === "blocked",
    signals: mergedSignals,
    ipHashPrefix,
    operation,
    source,
    now,
  };

  if (preDecision) {
    if (prevTier === "clean" && _cleanCount > 0) _cleanCount -= 1;
    else if (prevTier === "gradient_masked" && _gradientMaskedCount > 0) _gradientMaskedCount -= 1;

    if (postTier === "blocked") {
      _blockedCount += 1;
      recordThreatEvent(upgraded);
    } else if (postTier === "gradient_masked") {
      _gradientMaskedCount += 1;
    }
  }
  return upgraded;
}

export function quantizeCoarseScore(val) {
  if (typeof val !== "number" || !Number.isFinite(val)) return 50;
  if (val <= 0) return 0;
  return Math.max(5, Math.min(95, Math.round(val / 5) * 5));
}

function tierForMaskedSubscore(score) {
  if (score >= 80) return "Exemplary";
  if (score >= 62) return "Established";
  if (score >= 35) return "Building";
  return "Baseline";
}

function coarsePillarFillPct(tier) {
  if (tier === "Exemplary") return 95;
  if (tier === "Established") return 75;
  if (tier === "Building") return 50;
  if (tier === "Caution") return 25;
  return 15;
}

function canonicalJsonShield(val) {
  if (val === null || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => canonicalJsonShield(item)).join(",")}]`;
  }
  const keys = Object.keys(val).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonShield(val[k])}`).join(",")}}`;
}

export function applyGradientMasking(report, shieldDecision = null) {
  if (!report || typeof report !== "object") return report;
  const tier = shieldDecision?.tier === "gradient_masked" ? "gradient_masked" : "clean";
  if (tier !== "gradient_masked") {
    return {
      ...report,
      cso_shield: {
        tier: "clean",
        gradient_masked: false,
      },
    };
  }

  const maskedScore = quantizeCoarseScore(report.trust_score?.score_100);
  const p1Orig = report.two_part_score?.part1_wallet_usage;
  const p2Orig = report.two_part_score?.part2_tandabill_usage;
  const irOrig = report.internal_hbs_rewards;

  const maskedP1 = quantizeCoarseScore(p1Orig?.score_100 ?? maskedScore);
  const maskedP2 = quantizeCoarseScore(p2Orig?.score_100 ?? 50);
  const maskedComposite = quantizeCoarseScore(irOrig?.composite_score_100 ?? maskedScore);

  const maskedPart1Subs = Array.isArray(p1Orig?.subcategories)
    ? p1Orig.subcategories.map((sub) => ({
        ...sub,
        score_100: maskedP1,
        tier: sub.tier === "Caution" ? "Caution" : tierForMaskedSubscore(maskedP1),
        detail: "Coarse standing band verified (fine-grained feature delta masked).",
      }))
    : [];

  const p2Uninitiated = p2Orig?.status === "uninitiated" || p2Orig?.status === "founder_excluded";
  const maskedPart2Subs = Array.isArray(p2Orig?.subcategories)
    ? p2Orig.subcategories.map((sub) => ({
        ...sub,
        score_100: maskedP2,
        tier: p2Uninitiated ? "Baseline" : tierForMaskedSubscore(maskedP2),
        detail: "Coarse cooperative standing verified (fine-grained feature delta masked).",
      }))
    : [];

  const maskedPillars = Array.isArray(report.standing_pillars)
    ? report.standing_pillars.map((p) => ({
        ...p,
        fill_pct: coarsePillarFillPct(p.tier),
      }))
    : report.standing_pillars;

  const internalBand = irOrig?.internal_band || report.preview_band || "B1";
  const maskedSynthesisNote = `Coarse TandaHBS standing band (${maskedScore}/100 · ${internalBand}) verified with gradient-masked precision protection.`;

  const evidencePayload = JSON.stringify({
    schema: "tandahbs-swarm-evidence/v2.1-masked",
    chain_id: report.chain_id ?? 480,
    address: report.address,
    classification: report.trust_score?.classification,
    score_100: maskedScore,
    part1_score_100: maskedP1,
    part2_score_100: maskedP2,
    internal_composite_100: maskedComposite,
    preview_band: report.preview_band,
    posture: report.posture,
    gradient_masked: true,
  });
  const maskedSha256 = createHash("sha256").update(evidencePayload).digest("hex");
  const pepper = typeof process !== "undefined" ? process.env?.TANDAHBS_EVIDENCE_PEPPER : "";
  const maskedSeal = pepper
    ? createHmac("sha256", pepper).update(evidencePayload).digest("hex").slice(0, 32)
    : maskedSha256.slice(0, 32);

  let maskedAttestation = report.trust_attestation;
  if (report.trust_attestation?.typed_data?.message) {
    const maskedTypedData = {
      ...report.trust_attestation.typed_data,
      message: {
        ...report.trust_attestation.typed_data.message,
        score100: maskedScore,
      },
    };
    const canonicalAtt = canonicalJsonShield(maskedTypedData);
    const attDigest = createHash("sha256").update(canonicalAtt).digest("hex");
    maskedAttestation = {
      ...report.trust_attestation,
      typed_data: maskedTypedData,
      digest_sha256: attDigest,
      ...(pepper
        ? { oracle_seal: createHmac("sha256", pepper).update(canonicalAtt).digest("hex") }
        : report.trust_attestation.oracle_seal
          ? { oracle_seal: attDigest }
          : {}),
    };
  }

  return {
    ...report,
    trust_score: report.trust_score
      ? {
          ...report.trust_score,
          score_100: maskedScore,
        }
      : report.trust_score,
    two_part_score: report.two_part_score
      ? {
          ...report.two_part_score,
          part1_wallet_usage: p1Orig
            ? {
                ...p1Orig,
                score_100: maskedP1,
                subcategories: maskedPart1Subs,
              }
            : p1Orig,
          part2_tandabill_usage: p2Orig
            ? {
                ...p2Orig,
                score_100: maskedP2,
                subcategories: maskedPart2Subs,
              }
            : p2Orig,
        }
      : report.two_part_score,
    internal_hbs_rewards: irOrig
      ? {
          ...irOrig,
          composite_score_100: maskedComposite,
          synthesis_note: maskedSynthesisNote,
        }
      : irOrig,
    trust_attestation: maskedAttestation,
    standing_pillars: maskedPillars,
    swarm_evaluation: report.swarm_evaluation
      ? {
          ...report.swarm_evaluation,
          evidence_sha256: maskedSha256,
          sovereign_integrity_seal: maskedSeal,
        }
      : report.swarm_evaluation,
    cso_shield: {
      tier: "gradient_masked",
      gradient_masked: true,
    },
  };
}

export function createShieldBlockError(decision = null) {
  const err = new Error("cso_model_extraction_shield");
  err.statusCode = 429;
  err.code = "cso_model_extraction_shield";
  err.tier = "blocked";
  err.detail =
    "Automated model-extraction or coordinated Sybil-grid sweep blocked by Sovereign CSO HBS Shield.";
  if (decision?.ipHashPrefix) {
    err.ipHashPrefix = decision.ipHashPrefix;
  }
  return err;
}

export function getCsoShieldTelemetry() {
  const now = Date.now();
  pruneGlobalStream(now);
  return {
    schema: "cso-hbs-shield-telemetry/v1",
    shield: "CSO-HBS-SHIELD",
    startedUtc: _startedUtc,
    totalEvaluated: _totalEvaluated,
    cleanCount: _cleanCount,
    gradientMaskedCount: _gradientMaskedCount,
    blockedCount: _blockedCount,
    activeIpBuckets: _perIpWindows.size,
    activeGlobalEvents: _globalStream.length,
    activePivotKeys: _pivotWindow.size,
    thresholds: {
      gradientMaskMin: SHIELD_THRESHOLDS.GRADIENT_MASK_MIN,
      blockMin: SHIELD_THRESHOLDS.BLOCK_MIN,
    },
    recentThreatEvents: _recentThreatEvents.map((ev) => ({
      tag: ev.tag,
      tsUtc: ev.tsUtc,
      tier: ev.tier,
      anomalyScore: ev.anomalyScore,
      ipHashPrefix: ev.ipHashPrefix,
      operation: ev.operation,
      source: ev.source,
      signals: [...ev.signals],
      message: ev.message,
    })),
  };
}

export function resetCsoHbsShield() {
  _perIpWindows.clear();
  _globalStream.length = 0;
  _pivotWindow.clear();
  _recentThreatEvents.length = 0;
  _startedUtc = new Date().toISOString();
  _totalEvaluated = 0;
  _cleanCount = 0;
  _gradientMaskedCount = 0;
  _blockedCount = 0;
}
