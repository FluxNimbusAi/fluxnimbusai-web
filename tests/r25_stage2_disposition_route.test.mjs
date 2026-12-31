/**
 * R25 Stage-2 disposition routing test (card t_25a2b001)
 * Proves body.mode === "stage2_disposition" routes through handleStage1BrokerAction
 * (HMAC-gated 401 ERR_STAGE2_HMAC_INVALID) instead of falling through to
 * evaluateContribution's generic 400 INVALID_CONTRIBUTION_PAYLOAD path.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import handler from "../api/contributions.js";

test("POST mode=stage2_disposition routes to broker handler and fails closed on bad HMAC", async () => {
  const hadSecret = Object.prototype.hasOwnProperty.call(process.env, "GRADER_CAPABILITY_SECRET");
  const savedSecret = process.env.GRADER_CAPABILITY_SECRET;
  if (!hadSecret) {
    process.env.GRADER_CAPABILITY_SECRET = "r25-route-check-secret-0123456789abcdef";
  }

  const req = {
    method: "POST",
    headers: { host: "fluxnimbusai.com" },
    body: {
      mode: "stage2_disposition",
      ts: Math.floor(Date.now() / 1000),
      disposition: {
        kzn_id: "KZN-20261231-ABC123",
        decision: "ACCEPTED_FOR_PR",
        owner_pod: "pod1_newton_rewards",
        reason: "route check",
        decided_at: "2026-12-31T12:00:00Z",
        pr_ref: "",
      },
      hmac_sha256: "0".repeat(64),
    },
  };

  let statusCode = null;
  let bodySent = null;
  const res = {
    setHeader: () => {},
    status: (code) => { statusCode = code; return res; },
    json: (payload) => { bodySent = payload; },
  };

  try {
    await handler(req, res);
  } finally {
    if (!hadSecret) {
      if (savedSecret === undefined) delete process.env.GRADER_CAPABILITY_SECRET;
      else process.env.GRADER_CAPABILITY_SECRET = savedSecret;
    }
  }

  assert.equal(statusCode, 401);
  assert.equal(bodySent.code, "ERR_STAGE2_HMAC_INVALID");
});
