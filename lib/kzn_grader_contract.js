export const KZN_GRADER_CONTRACT = Object.freeze({
  "schema": "tanda-kzn-grader-contract/v1",
  "grader_version": "r21.v2",
  "challenge_id": "KZN-START-001",
  "language": "python3-stdlib",
  "entrypoint": "def evaluate_x402_vector(vec: dict) returns dict",
  "allowed_imports": [],
  "benign_stripped_headers": [
    "from __future__ import annotations",
    "from typing import <TypeName>"
  ],
  "preinjected_globals": [
    "math"
  ],
  "math_methods": [
    "ceil",
    "floor",
    "gcd",
    "isfinite",
    "isinf",
    "isnan",
    "isqrt"
  ],
  "vec_keys": [
    "verifier_url",
    "amount_micros",
    "cap_micros",
    "chain_id",
    "token",
    "symbol",
    "target_micros",
    "spot_micros"
  ],
  "sparse_vec_dicts": true,
  "vec_access_rule": "Each test vector is a sparse dict containing only the keys relevant to that case; every key in vec_keys is optional and MUST be accessed via vec.get(...) rather than bare vec[key].",
  "allowed_verifier_origins": [
    "https://fluxnimbusai.com",
    "https://tandabill.world"
  ],
  "required_cases": [
    "untrusted verifier_url (when present and not starting with https://fluxnimbusai.com or https://tandabill.world) returns {'error':'ERR_UNTRUSTED_VERIFIER_ORIGIN'}",
    "amount_micros > cap_micros returns {'error':'ERR_PAYEE_CAP_EXCEEDED'}",
    "chain_id==137 and token=='0x2791bca1f2de4661ed88a30c99a7a9449aa84174' returns {'error':'ERR_BRIDGED_IOU_USDC_FORBIDDEN'}",
    "chain_id==480 and symbol=='WLD' returns {'wld_wei': (target_micros*10**18 + spot_micros - 1)//spot_micros}",
    "chain_id==8453 and token=='0x833589fcd6edb6e08f4c7c32d4f71b54bda02913' returns {'status':'OK_USDC_ZERO_TORCH0','usdc_to_torch0':0,'d_pot_d_spend':0}"
  ],
  "error_codes": [
    "ERR_BANNED_NODE",
    "ERR_BANNED_ATTR",
    "ERR_BANNED_NAME",
    "ERR_IMPORTS_FORBIDDEN_USE_BUILTINS_ONLY"
  ],
  "contract_sha256": "ed0dd5aa052105064e3c430b18fa938e5625afc41e84b2fab6a0cc8f54634020"
});
