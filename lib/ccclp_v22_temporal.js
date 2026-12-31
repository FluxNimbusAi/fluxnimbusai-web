// CCCLP v2.2 Temporal Bureau Library (Law S0, Zero Deps)
import crypto from "crypto";

export const WEEK_SEC = 604800;
export const WEEK_MS = 604800000;
export const EPOCH_STANDING_CAP_BP = 150;
export const EPOCH_SATURATION_BASE = 0.20;
export const GRACE_WEEKS = 2;
export const HALF_LIFE_WEEKS = 13;
export const MAX_REDEMPTION_PER_EPOCH = 3.0;
export const SIM_MAX_OFFSET_SEC = 365 * 86400;

/**
 * Compute epoch ID from seconds since Unix epoch.
 */
export function epochIdFromSec(nowSec) {
  return Math.floor(Number(nowSec) / WEEK_SEC);
}

/**
 * Compute standing cap in basis points for given verified units.
 * Curve: 0->0, 1->120, 2->144, 3->149, 4->150, 5->150 (cap at 150 bp).
 */
export function epochStandingCapBp(units) {
  const u = Math.max(0, Number(units));
  return Math.round(EPOCH_STANDING_CAP_BP * (1 - Math.pow(EPOCH_SATURATION_BASE, u)));
}

/**
 * Apply standing gain or redemption credit based on state and new units.
 * Returns updated state object with deltas.
 */
export function applyEpochStandingGain(state, units, nowSec) {
  const epoch_id = epochIdFromSec(nowSec);
  let { 
    active_bonus_bp = 0, 
    lifetime_verified_units = 0, 
    last_verified_work_sec = 0,
    redemption_units_owed = 0,
    epoch_redemption_credited = 0,
    ever_sealed_6000 = false,
    base_floor_bp = 2500, // Default base floor if not present
    last_active_epoch = 0,
    epoch_positive_units = 0
  } = state;

  let standing_delta_bp = 0;
  let redemption_credited = 0;

  // Reset intra-epoch counter on new epoch (fresh saturation curve)
  if (epoch_id !== last_active_epoch) {
    epoch_positive_units = 0;
  }

  // Materialize lazy dormancy decay before any gain logic (Guard 1)
  const effectiveBonusBp = computeDecayedBonusBp(active_bonus_bp, last_verified_work_sec, nowSec);
  
  // Handle redemption paydown first if owed > 0
  if (redemption_units_owed > 0) {
    // Reset credited counter on new epoch
    if (epoch_id !== last_active_epoch) {
      epoch_redemption_credited = 0;
    }

    const remainingCreditable = Math.max(0, MAX_REDEMPTION_PER_EPOCH - epoch_redemption_credited);
    redemption_credited = Math.min(units, remainingCreditable);
    
    if (redemption_credited > 0) {
      redemption_units_owed -= redemption_credited;
      epoch_redemption_credited += redemption_credited;
      
      // Update state fields on partial/full credit
      last_active_epoch = epoch_id;
      last_verified_work_sec = nowSec;
      active_bonus_bp = effectiveBonusBp;
      lifetime_verified_units += units;
    }
    
    return { 
      state: { ...state, redemption_units_owed: Number(Math.max(0, redemption_units_owed).toFixed(4)), epoch_redemption_credited: Number(epoch_redemption_credited.toFixed(4)), last_active_epoch, last_verified_work_sec, active_bonus_bp, lifetime_verified_units },
      standing_delta_bp: 0,
      redemption_credited,
      epoch_id
    };
  }

  // Normal standing gain path using intra-epoch units (NOT lifetime)
  const prevEpochUnits = epoch_positive_units;
  const newCapBp = epochStandingCapBp(prevEpochUnits + units);
  const oldCapBp = epochStandingCapBp(prevEpochUnits);
  
  standing_delta_bp = newCapBp - oldCapBp;
  
  if (standing_delta_bp > 0) {
    // Guard 1: Materialize decay into nextBonusBp before adding delta
    const nextBonusBp = effectiveBonusBp + standing_delta_bp;
    
    active_bonus_bp = nextBonusBp;
    epoch_positive_units = prevEpochUnits + units;
    lifetime_verified_units += units;
    last_verified_work_sec = nowSec;
    last_active_epoch = epoch_id;
    
    // Check seal threshold using base floor + materialized bonus
    if ((base_floor_bp + nextBonusBp) >= 6000) {
      ever_sealed_6000 = true;
    }
  }

  return {
    state: { 
      ...state, 
      active_bonus_bp, 
      lifetime_verified_units, 
      last_verified_work_sec,
      last_active_epoch,
      epoch_positive_units,
      ever_sealed_6000 
    },
    standing_delta_bp,
    redemption_credited: 0,
    epoch_id
  };
}

/**
 * Compute decayed bonus bp after grace period using half-life decay.
 */
export function computeDecayedBonusBp(activeBonusBp, lastVerifiedWorkSec, nowSec) {
  if (activeBonusBp <= 0 || lastVerifiedWorkSec <= 0) {
    return Math.max(0, Math.floor(activeBonusBp || 0));
  }

  const deltaWeeks = Math.max(0, (nowSec - lastVerifiedWorkSec) / WEEK_SEC);
  const excessWeeks = Math.max(0, deltaWeeks - GRACE_WEEKS);
  
  // Exponential decay: bonus * 2^(-excess/half_life)
  return Math.floor(activeBonusBp * Math.pow(0.5, excessWeeks / HALF_LIFE_WEEKS));
}

/**
 * Classify bureau status based on full state vector.
 */
export function classifyBureauStatus({
  base_floor_bp = 2500,
  active_bonus_bp = 0,
  effective_score_bp = 0,
  lifetime_verified_units = 0,
  ever_sealed_6000 = false,
  last_verified_work_sec = 0,
  now_sec = Math.floor(Date.now() / 1000),
  historical_malice_flags = 0,
  redemption_units_owed = 0,
  probe_llr = 0
}) {
  // Precedence 1: Redemption in progress
  if (redemption_units_owed > 0) {
    return {
      bureau_status: "PROBATION_REDEEMING",
      bureau_label: "Review Watch (Redeeming)",
      bureau_explanation: "$0 HBA cap during redemption paydown.",
      seal_freshness: "unsealed",
      credit_file_history_permanent: true,
      b5_eligible: historical_malice_flags < 3,
      voice_weight_bps: 0 // Forced zero during probation
    };
  }

  const deltaWeeks = last_verified_work_sec <= 0 ? Infinity : (now_sec - last_verified_work_sec) / WEEK_SEC;
  const isSealedFresh = effective_score_bp >= 6000 && deltaWeeks <= 13 && redemption_units_owed === 0;

  // Precedence 2: Active Sealed Steward
  if (isSealedFresh) {
    return {
      bureau_status: "ACTIVE_SEALED_STEWARD",
      bureau_label: "Active Sealed Steward",
      bureau_explanation: "Full trust seal active within freshness window.",
      seal_freshness: "active",
      credit_file_history_permanent: true,
      b5_eligible: historical_malice_flags < 3
    };
  }

  // Precedence 3: Paused Dormant (was sealed, now expired)
  if ((ever_sealed_6000 || (base_floor_bp + active_bonus_bp) >= 6000) && effective_score_bp < 6000) {
    return {
      bureau_status: "SEAL_PAUSED_DORMANT",
      bureau_label: "Seal Paused (Dormant)",
      bureau_explanation: "Trust seal expired due to inactivity beyond grace period.",
      seal_freshness: "expired",
      credit_file_history_permanent: true,
      b5_eligible: historical_malice_flags < 3
    };
  }

  // Precedence 4: Passive Sideliner (never verified work)
  if (lifetime_verified_units === 0 && last_verified_work_sec <= 0) {
    return {
      bureau_status: "PASSIVE_SIDELINER_CAPPED",
      bureau_label: "Passive Sideliner (Capped)",
      bureau_explanation: "No active seal or verified contribution history.",
      seal_freshness: "unsealed",
      credit_file_history_permanent: true,
      b5_eligible: historical_malice_flags < 3,
      cap_reason: "passive_sideliner_no_active_seal"
    };
  }

  // Precedence 5: Building Active (default)
  return {
    bureau_status: "BUILDING_ACTIVE",
    bureau_label: "Building History (Active)",
    bureau_explanation: "Accumulating verified work toward trust seal.",
    seal_freshness: "unsealed",
    credit_file_history_permanent: true,
    b5_eligible: historical_malice_flags < 3
  };
}

/**
 * Behavioral tag override logic for malicious actors.
 */
export function behavioralTagOverride(baseTag, historical_malice_flags, redemption_units_owed) {
  const malice = Number(historical_malice_flags || 0);
  const owed = Number(redemption_units_owed || 0);

  if (malice > 0 && owed > 0) {
    return "PROBATION_REDEEMING";
  }
  
  if (malice > 0 && owed === 0) {
    return "REDEEMED_HISTORICAL_SCAR";
  }

  return baseTag;
}

/**
 * Build HMAC preimage for dogfood simulation namespace.
 */
export function buildDogfoodSimHmacPreimage({ method, path, target, ts, simNowSec }) {
  const m = String(method || "").toUpperCase();
  const p = String(path || "");
  const t = String(target || "").toLowerCase();
  const timestamp = String(ts || "");

  if (simNowSec === null || simNowSec === undefined) {
    return `TANDA_DOGFOOD_QUOTA_V1|${m}|${p}|${t}|${timestamp}`;
  } else {
    const sim = String(simNowSec);
    return `TANDA_DOGFOOD_SIM_V1|${m}|${p}|${t}|${timestamp}|${sim}`;
  }
}

/**
 * Verify dogfood simulation headers with real-clock timestamp validation.
 */
export function verifyDogfoodSimHeaders(headers, { method, path, target, secret, realNowSec }) {
  // Case-insensitive header lookup helper
  const getHeader = (name) => {
    const lowerName = name.toLowerCase();
    for (const [key, value] of Object.entries(headers || {})) {
      if (key.toLowerCase() === lowerName) return value;
    }
    return undefined;
  };

  const hmacHeader = getHeader("x-tanda-dogfood-hmac");
  const tsHeader = getHeader("x-tanda-dogfood-ts");
  const simHeader = getHeader("x-tanda-simulated-now-sec");

  // Validate HMAC format (64-hex)
  if (!hmacHeader || !/^[a-f0-9]{64}$/i.test(hmacHeader)) {
    return { ok: false, error: "Invalid HMAC format" };
  }

  // Validate timestamp against REAL clock (+/- 300s)
  const ts = Number(tsHeader);
  if (!Number.isFinite(ts) || Math.abs(realNowSec - ts) > 300) {
    return { ok: false, error: "Timestamp outside valid window" };
  }

  // Parse simulated time if present (ignore blank, require safe integer)
  let simNowSec = null;
  let isSim = false;
  
  const simTrimmed = String(simHeader || "").trim();
  if (simTrimmed !== "") {
    const simVal = Number(simHeader);
    if (!Number.isSafeInteger(simVal)) {
      return { ok: false, error: "Invalid simulated time format" };
    }
    
    // Clamp check: +/- 365 days from real now
    const maxOffset = SIM_MAX_OFFSET_SEC;
    if (Math.abs(simVal - realNowSec) > maxOffset) {
      return { ok: false, error: "Simulated time out of bounds" };
    }
    
    simNowSec = simVal;
    isSim = true;
  }

  // Build preimage and verify HMAC
  const preimage = buildDogfoodSimHmacPreimage({ method, path, target, ts, simNowSec });
  
  if (!secret || secret.length < 32) {
    return { ok: false, error: "Secret too short (min 32 chars)" };
  }

  const hmac = crypto.createHmac("sha256", secret);
  hmac.update(preimage);
  const computedHmac = hmac.digest("hex");

  // Timing-safe comparison
  try {
    const valid = crypto.timingSafeEqual(
      Buffer.from(hmacHeader.toLowerCase(), "hex"),
      Buffer.from(computedHmac, "hex")
    );
    
    if (!valid) {
      return { ok: false, error: "HMAC mismatch" };
    }
  } catch (err) {
    return { ok: false, error: "HMAC verification failed" };
  }

  // Derive caller key from target (do NOT trust x-tanda-caller-key header)
  const callerKey = "dogfood:" + String(target || "").toLowerCase();

  return {
    ok: true,
    isSim,
    namespace: isSim ? "dogfood-sim" : "wallet",
    simNowSec: isSim ? simNowSec : null,
    callerKey
  };
}

/**
 * Generate cache key namespaced by mode.
 */
export function namespaceCacheKey(namespace, hash) {
  const prefix = namespace === "dogfood-sim" ? "dogfood-sim:" : "wallet:";
  return `${prefix}${hash}`;
}
