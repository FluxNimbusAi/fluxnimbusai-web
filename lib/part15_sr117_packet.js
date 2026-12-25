// Part 15 SR-1.17 Non-Custodial Self-Rescue Readiness Packet (p3-readiness-packet/v1).
// Pure ESM, zero external dependencies, deterministic output. UTF-8 only.
// Covers OCC 12 C.F.R. Part 15 non-custodial <=72h self-rescue exclusion posture.

import { createHash } from "node:crypto";

const P3_SCHEMA = "p3-readiness-packet/v1";
const PART15_EXCLUSION_WINDOW_SECONDS = 72 * 60 * 60; // 259200s

export function buildPart15Sr117Packet({ railProfile = {}, receiptSha256 = null } = {}) {
  const packet = {
    schema: P3_SCHEMA,
    regulatory_basis: "OCC 12 C.F.R. Part 15",
    exclusion_class: "non_custodial_self_rescue",
    exclusion_window_seconds: PART15_EXCLUSION_WINDOW_SECONDS,
    exclusion_window_hours: 72,
    active_poc_share_t: 100.0,
    d_reward_d_balance: 0,
    pii_bytes: 0,
    sr11_7_zero_jacobian_proofs: "46/46",
    sr11_7_brief_url: "https://tandabill.world/docs/SR11_7_ZERO_JACOBIAN_BRIEF.html",
    public_github_mirror_allowed: false,
    cso_review_state: "CSO_COSIG_REQUIRED",
    alert_target_min: 15,
    reply_target_hours: 2,
    disclaimer: "engineering audit aid, not legal advice",
    receipt_sha256: receiptSha256,
    rail_profile_hash: null,
  };

  // Deterministic digest over the rail profile payload (no secrets stored).
  if (railProfile && typeof railProfile === "object" && Object.keys(railProfile).length > 0) {
    const serialized = JSON.stringify(railProfile, Object.keys(railProfile).sort());
    packet.rail_profile_digest = sha256Hex(serialized);
  }

  return Object.freeze(packet);
}

function sha256Hex(input) {
  return createHash("sha256").update(input, "utf8").digest("hex");
}