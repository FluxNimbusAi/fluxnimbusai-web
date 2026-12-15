// V1-C Door-A/Door-B parity regression (t_9d121052 slice 3, order
// gm_20261215_nimbus_0315). Eight vectors: OFAC SDN hex case-parity quarantine
// + veto-zero; @ronin real handle carries no false quarantine alias;
// vitalik.eth handle -> hex -> calm-info contract (64/100, public_info tier,
// Split enabled, zero false alarm); @samaltman no false alarm; handle/hex
// case parity; advisory path intact for non-canonical sink wallets.
// Door-B parity: the mcp surface consumes the same primitives
// (veto_zero || score_100 === 0) and the token sanitizer preserves handles.
import assert from "node:assert/strict";
import {
  CANONICAL_HIGH_TRAFFIC_PUBLIC_WALLETS,
  isQuarantinedAddress,
  multiplicativeVeto,
  publicSinkCalmState,
  resolveBenchmarkHandle,
  sanitizeHandleToken,
} from "../api/wallet-behavior.js";

const OFAC_UPPER = "0x098B716B8Aaf21512996dC57EB0615e2383E2f96";
const OFAC_LOWER = "0x098b716b8aaf21512996dc57eb0615e2383e2f96";
const VITALIK_HEX = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045";

// V1 — OFAC SDN hex (spec upper-case form) quarantines case-insensitively.
assert.equal(isQuarantinedAddress(OFAC_UPPER), true);

// V2 — synced-seed lower form yields the identical verdict (case parity).
assert.equal(isQuarantinedAddress(OFAC_LOWER), true);

// V3 — quarantine veto floors the score to 0 and the Door-B consumption
// expression (veto_zero || score_100 === 0) agrees with the vetoed score.
assert.equal(multiplicativeVeto(100, true), 0);
const doorBIsQuarantined = (report) =>
  Boolean(report.veto_zero || report.trust_score?.score_100 === 0);
assert.equal(
  doorBIsQuarantined({
    veto_zero: false,
    trust_score: { score_100: multiplicativeVeto(100, true) },
  }),
  true,
);

// V4 — @ronin real handle: no benchmark map entry -> null resolution -> no
// false quarantine alias; garbage strings never quarantine.
assert.equal(resolveBenchmarkHandle("@ronin"), null);
assert.equal(isQuarantinedAddress("0xronin"), false);

// V5 — vitalik.eth handle resolves to the canonical hex which carries the
// pinned calm-info contract (64/100, public_info, Split enabled).
const vResolve = resolveBenchmarkHandle("vitalik.eth");
assert.equal(vResolve && vResolve.lower ? vResolve.lower : vResolve, VITALIK_HEX);
assert.equal(CANONICAL_HIGH_TRAFFIC_PUBLIC_WALLETS.has(VITALIK_HEX), true);
const calm = publicSinkCalmState(VITALIK_HEX);
assert.ok(calm, "calm state must exist for canonical wallet");
assert.equal(calm.severity, "advisory");
assert.equal(calm.label, "Info: Public High-Traffic Wallet");
assert.equal(calm.display_tier, "public_info");
assert.equal(calm.split_enabled, true);
assert.equal(calm.calm_score_100, 64);

// V6 — @samaltman: handle token sanitizes, no quarantine, no calm state.
assert.equal(isQuarantinedAddress("@samaltman"), false);
assert.equal(publicSinkCalmState("@samaltman"), null);
assert.ok(sanitizeHandleToken("@samaltman", { preserveAt: true }));

// V7 — handle/hex case parity: upper-case canonical hex yields the same
// frozen calm contract object content.
assert.deepEqual(publicSinkCalmState("0xD8DA6BF26964AF9D7EED9E03E53415D37AA96045"), calm);

// V8 — advisory path intact: non-canonical sink wallet gets null calm state
// (advisory flag path unchanged) and a non-quarantined score is untouched.
assert.equal(publicSinkCalmState("0x1111111111111111111111111111111111111111"), null);
assert.equal(multiplicativeVeto(83, false), 83);

console.log("door-a-parity: 8/8 vectors PASS");