// Sovereign Gate-0 Executive Advisory Intake Endpoint (COMMS-3F).
// Dedicated private route backing fluxnimbusai.com/#advisory-form (lane: ADV).
// Enforces Gate-0 prompt-injection quarantine (422), Stage-0 Quarantine (queue_weight=0,
// immediate_hbs_points=0), zero public GitHub mirror, deterministic TSE-KZN-V1 ticketCommit,
// CSO co-sig SLA targets (<15m alert, <2h curated reply), and optional non-blocking wake webhook.

import {
  CONTRIB_DAILY_LIMIT,
  evaluateContribution,
  fireWakeWebhook,
  getContributionLedgerSummary,
} from "./contributions.js";
import { applyContributionsCors, applyRateLimitHeaders } from "./_cors_and_receipt.js";
import { extractIpKey } from "./wallet-behavior.js";
import { buildPart15Sr117Packet } from "../lib/part15_sr117_packet.js";

const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;

async function readJsonBody(req) {
  if (req?.body !== undefined && req.body !== null) {
    if (typeof req.body === "object") return req.body;
    if (typeof req.body === "string") return JSON.parse(req.body);
  }
  const chunks = [];
  let total = 0;
  for await (const ch of req) {
    const buf = typeof ch === "string" ? Buffer.from(ch) : ch;
    total += buf.length;
    if (total > 16384) {
      throw new Error("payload_too_large");
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : null;
}

export async function evaluateAdvisory(payload, opts = {}) {
  const raw = payload && typeof payload === "object" ? { ...payload } : {};
  const org = typeof raw.organization === "string" ? raw.organization.trim() : "";
  const focus = typeof raw.focus === "string" ? raw.focus.trim() : "IHITL and Multi-Agent Governance";
  if (!raw.title && org) {
    raw.title = `Advisory: ${focus} (${org})`.slice(0, 80);
  }
  raw.category = raw.category || "code-security";
  raw.lane = "ADV";
  const result = await evaluateContribution(raw, opts);
  if (!result || !result.ok) {
    return result;
  }
  const receipt = {
    ...result.receipt,
    lane: "ADV",
    triage_lane: "P3_ENTERPRISE_ADVISORY",
    sla_target: "2h_cso_cosig",
    sla_alert_target: "15m",
    private_lane: true,
    public_github_mirror_allowed: false,
    stage: "stage0_quarantine",
    queue_weight: 0,
    immediate_hbs_points: 0,
    advisory_sla: {
      alert_target_min: 15,
      reply_target_hours: 2,
      tier: "CSO_COSIG_PRIVATE_ALERT",
    },
  };
  return {
    ...result,
    schema: "tanda-advisory/v1",
    private_lane: true,
    public_github_mirror_allowed: false,
    advisory_sla: receipt.advisory_sla,
    readiness_packet: buildPart15Sr117Packet({ railProfile: raw.rail_profile || {}, receiptSha256: receipt.receipt_sha256 || null }),
    cso_review_state: "CSO_COSIG_REQUIRED",
    receipt,
  };
}

export default async function handler(req, res) {
  if (applyContributionsCors(req, res)) {
    return;
  }
  const method = String(req?.method || "GET").toUpperCase();
  applyRateLimitHeaders(res, { limit: CONTRIB_DAILY_LIMIT, remaining: CONTRIB_DAILY_LIMIT, resetSeconds: 86400 });

  if (method === "GET") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    const summary = getContributionLedgerSummary();
    res.status(200).json({
      schema: "tanda-advisory-info/v1",
      lane: "ADV",
      private_lane: true,
      public_github_mirror_allowed: false,
      advisory_sla: {
        alert_target_min: 15,
        reply_target_hours: 2,
        tier: "CSO_COSIG_PRIVATE_ALERT",
      },
      daily_limit_per_caller: summary.daily_limit_per_caller,
    });
    return;
  }

  if (method !== "POST") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "Method not allowed. Use POST to submit private advisory intake." });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    const msg = err?.message === "payload_too_large"
      ? "Payload exceeds 16 KB safety ceiling."
      : "Malformed JSON payload.";
    res.status(400).json({ ok: false, code: "INVALID_ADVISORY_PAYLOAD", error: msg });
    return;
  }

  const rawHandle = typeof body?.handle === "string" ? body.handle.trim() : "";
  const ipCallerKey = `ip:${extractIpKey(req)}`;
  const handleKey = ADDRESS_RE.test(rawHandle) ? `w:${rawHandle.toLowerCase()}` : null;
  const rawIdem = req?.headers?.["idempotency-key"] ?? req?.headers?.["Idempotency-Key"] ?? "";
  const idempotencyKey = Array.isArray(rawIdem) ? String(rawIdem[0] || "").trim() : String(rawIdem || "").trim();
  const reqUrl = String(req?.url || "");
  const sandboxQuery = req?.query?.sandbox === "1" || /[?&]sandbox=1(?:&|$)/.test(reqUrl);

  const result = await evaluateAdvisory(body, {
    callerKey: ipCallerKey,
    handleKey,
    idempotencyKey,
    sandbox: sandboxQuery,
  });

  if (result?.ok && !result.deduped && !sandboxQuery) {
    void fireWakeWebhook(result.receipt, { source: "api/advisory" });
  }
  if (result?.quota) {
    applyRateLimitHeaders(res, {
      limit: result.quota.daily_limit,
      remaining: result.quota.remaining_24h,
      resetSeconds: result.status === 429 ? (result.retry_after_seconds || 3600) : 86400,
    });
  }
  if (result?.status === 429) {
    res.setHeader("Retry-After", String(result.retry_after_seconds || 3600));
  }
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.status(result.status).json(result);
}
