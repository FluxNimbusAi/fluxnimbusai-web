/**
 * Canonical PoT x PoC v5.4 vector loader and Gram determinant helper for
 * fluxnimbusai.com/mcp. Reads the byte-identical scripts/pot_poc_v54_vectors.json
 * fixture mirrored from FluxNimbusAi/tanda/packages/trust-guard/src/.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import { fileURLToPath } from "node:url";

const VECTORS_URL = new URL("../scripts/pot_poc_v54_vectors.json", import.meta.url);
const VECTORS_RAW = fs.readFileSync(fileURLToPath(VECTORS_URL));

export const POT_POC_V54_VECTORS_TEXT = VECTORS_RAW.toString("utf8");
export const POT_POC_V54_VECTORS_SHA256 = createHash("sha256")
  .update(VECTORS_RAW)
  .digest("hex");
export const POT_POC_V54_VECTORS = Object.freeze(JSON.parse(POT_POC_V54_VECTORS_TEXT));

export const POT_POC_V54_SUMMARY = Object.freeze({
  schema: POT_POC_V54_VECTORS.schema,
  suite_version: POT_POC_V54_VECTORS.suite_version,
  hbs_engine_version: POT_POC_V54_VECTORS.hbs_engine_version,
  mcp_tool_count: POT_POC_V54_VECTORS.mcp_tool_count,
  vectors_sha256: POT_POC_V54_VECTORS_SHA256,
  balance_orthogonality_score: 50.0,
  d_pot_d_balance: 0,
  hodge_cyclic_wash_residual: 0.0,
  helmholtz_max_dust_psi: POT_POC_V54_VECTORS.screened_helmholtz_dirichlet_grounding.max_dust_ring_psi,
  helmholtz_min_newcomer_psi: POT_POC_V54_VECTORS.screened_helmholtz_dirichlet_grounding.min_honest_newcomer_psi,
  nsmf_one_human_hundred_bots_flow: 1.0,
  youden_j_min: POT_POC_V54_VECTORS.ville_youden_floor_compression.j_min,
  canary_defect_rate: POT_POC_V54_VECTORS.ville_youden_floor_compression.canary_defect_rate,
  erc8183_gram_det_orthogonal: 1.0,
  erc8183_gram_det_collusive: 0.0,
  cvar_hopper_continuity_factor: POT_POC_V54_VECTORS.cvar_168h_hbs_river_eta.hopper_case.expected_continuity_factor,
  clean_bands_eta_t: 1.0,
  genesis_cap_wei: POT_POC_V54_VECTORS.v54_uint256_6bucket_conservation.genesis_cap_wei,
  drift_wei: "0",
  newcomer_6000bp_neff1_w_art_max_ratio:
    POT_POC_V54_VECTORS.v54_uint256_6bucket_conservation.anti_hit_and_run_cap.newcomer.expected_w_art_max_ratio,
  strict_0017_scope:
    POT_POC_V54_VECTORS.v54_uint256_6bucket_conservation.anti_hit_and_run_cap.strict_0017_scope,
  live_probe_6309bp_neff2_w_art_max_ratio:
    POT_POC_V54_VECTORS.v54_uint256_6bucket_conservation.anti_hit_and_run_cap.live_multi_epoch_probe.expected_w_art_max_ratio,
  epost_zone_a_uses_balance_of:
    POT_POC_V54_VECTORS.v54_uint256_6bucket_conservation.epost_firewall_and_quorum_draft.zone_a_inside_tandahbs_pot.uses_balance_of,
  epost_max_active_seats:
    POT_POC_V54_VECTORS.v54_uint256_6bucket_conservation.epost_firewall_and_quorum_draft.zone_b_post_train2_pool1_quorum_draft.max_active_seats,
  mechanism_invariants_count:
    POT_POC_V54_VECTORS.v54_uint256_6bucket_conservation.mechanism_invariants_v53_v54.count,
});

export function computeGramDeterminant3x3(vectors) {
  if (!Array.isArray(vectors) || vectors.length !== 3) {
    throw new TypeError("vectors must contain exactly 3 lineage vectors");
  }
  const normalized = vectors.map((vec) => {
    if (!Array.isArray(vec) || vec.length === 0) return null;
    const norm = Math.sqrt(vec.reduce((acc, x) => acc + Number(x) * Number(x), 0));
    if (!Number.isFinite(norm) || norm <= 0) return null;
    return vec.map((x) => Number(x) / norm);
  });
  if (normalized.some((v) => v === null)) return 0.0;
  const g = Array.from({ length: 3 }, (_, i) =>
    Array.from({ length: 3 }, (_, j) =>
      normalized[i].reduce((acc, x, k) => acc + x * normalized[j][k], 0),
    ),
  );
  const det =
    g[0][0] * (g[1][1] * g[2][2] - g[1][2] * g[2][1]) -
    g[0][1] * (g[1][0] * g[2][2] - g[1][2] * g[2][0]) +
    g[0][2] * (g[1][0] * g[2][1] - g[1][1] * g[2][0]);
  return Math.abs(det) < 1e-12 ? 0.0 : det;
}
