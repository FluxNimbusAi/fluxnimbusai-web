#!/usr/bin/env python3
"""R25 Card 1: Complete Stage-2 Disposition & Live Rescue edits."""
from pathlib import Path

ROOT = Path("C:/Users/dbvis/agent-bench/wt-flux/fnw-r25-stage2-rescue")

def edit_file(path, old, new, count=1):
    """Edit file in place with UTF-8 LF encoding, assert exact anchor count."""
    p = ROOT / path
    content = p.read_text(encoding="utf-8")
    content_lf = content.replace('\r\n', '\n')
    
    actual_count = content_lf.count(old)
    assert actual_count == count, f"Anchor mismatch in {path}: expected {count}, found {actual_count}\nOld string:\n{old[:200]}..."
    
    new_content = content_lf.replace(old, new, count)
    with open(p, 'wb') as f:
        f.write(new_content.encode('utf-8'))
    
    print(f"Edited {path}")

# 3b. Fix resetContributionsForTests - add _stage2DispositionIndex.clear()
old_reset = r"""export function resetContributionsForTests() {
  _contribKvWindowStart = 0;
  _contribKvOps = 0;
  _records.length = 0;
  _hashIndex.clear();
  _callerLog.clear();
  _claimCommitmentIndex.clear();
  _receiptShaIndex.clear();
  _kznIdIndex.clear();
  _stage1PendingIndex.clear();
  _stage1VerdictIndex.clear();
  for (const c of VALID_CATEGORIES) _categoryCounts[c] = 0;
}"""

new_reset = r"""export function resetContributionsForTests() {
  _contribKvWindowStart = 0;
  _contribKvOps = 0;
  _records.length = 0;
  _hashIndex.clear();
  _callerLog.clear();
  _claimCommitmentIndex.clear();
  _receiptShaIndex.clear();
  _kznIdIndex.clear();
  _stage1PendingIndex.clear();
  _stage1VerdictIndex.clear();
  _stage2DispositionIndex.clear();
  for (const c of VALID_CATEGORIES) _categoryCounts[c] = 0;
}"""

edit_file("api/contributions.js", old_reset, new_reset)

# 3c. Add _stage2DispositionIndex declaration - find where _stage1VerdictIndex is declared
# Need to read the file to find the exact location
p = ROOT / "api/contributions.js"
content = p.read_text(encoding="utf-8")
lines = content.split('\n')

# Find _stage1VerdictIndex declaration
for i, line in enumerate(lines):
    if "_stage1VerdictIndex" in line and "new Map()" in line:
        # Insert after this line and the next one (which should be _stage1PendingIndex)
        insert_idx = i + 2  # After both declarations
        lines.insert(insert_idx, "const _stage2DispositionIndex = new Map(); // kidLower -> canonicalDisposition")
        break

new_content = '\n'.join(lines)
with open(p, 'wb') as f:
    f.write(new_content.encode('utf-8'))
print("Added _stage2DispositionIndex declaration")

# 3d. Add stage2_disposition logic in evaluateContribution
old_diag = r"""  // Wave COMMS-2 GTM-2B: diagnostics attachments (SEC rescue, SUP doctor, AgentID OIDC)
  const diagnostics = {};
  if (raw.lane === "SEC" && typeof raw.bill_address === "string") {
    diagnostics.p0_rescue_diagnostic = inspectChain480BillRescue({ billAddress: raw.bill_address, rpcCall: opts.rpcCall || null });
  }"""

new_diag = r"""  // Wave COMMS-2 GTM-2B: diagnostics attachments (SEC rescue, SUP doctor, AgentID OIDC)
  const diagnostics = {};
  if (raw.lane === "SEC" && typeof raw.bill_address === "string") {
    diagnostics.p0_rescue_diagnostic = inspectChain480BillRescue({ billAddress: raw.bill_address, rpcCall: opts.rpcCall || null });
  }

  // Wave R25 Stage-2: Live on-chain rescue for P0_SECURITY_RESCUE lane or bill_address present
  if (triage.triage_lane === "P0_SECURITY_RESCUE" || raw.bill_address) {
    const candidateBill = raw.bill_address || (String(cleanTitle + " " + cleanSummary).match(/0x[0-9a-fA-F]{40}/) || [""])[0];
    if (candidateBill && ADDRESS_RE.test(candidateBill)) {
      if (opts.rpcCall) {
        // Keep sync path for tests
        diagnostics.p0_rescue_diagnostic = inspectChain480BillRescue({ billAddress: candidateBill, rpcCall: opts.rpcCall });
      } else {
        try {
          const liveResult = await inspectChain480BillRescueLive({
            billAddress: candidateBill,
            fetchFn: opts.fetchFn || globalThis.fetch,
          });
          diagnostics.p0_rescue_diagnostic_live = liveResult;
        } catch (err) {
          diagnostics.p0_rescue_diagnostic_live = { error: "rpc_unavailable", onchain_queried: false };
        }
      }
    }
  }"""

edit_file("api/contributions.js", old_diag, new_diag)

# 3e. Add stage2_disposition handler in handleStage1BrokerAction
old_stage1 = r"""  if (mode === "stage1_verdict") {"""

new_stage1 = r"""  if (mode === "stage2_disposition") {
    const d = body?.disposition;
    const kid = String(d?.kzn_id || "").trim();
    if (!/^KZN-\d{8}-[A-F0-9]{6}$/i.test(kid)) {
      return { ok: false, status: 400, code: "INVALID_KZN_ID", pii_bytes: 0 };
    }
    const decision = String(d?.decision || "").trim();
    if (!["ACCEPTED_FOR_PR", "NEEDS_REPRO", "DUPLICATE"].includes(decision)) {
      return { ok: false, status: 400, code: "INVALID_DECISION", pii_bytes: 0 };
    }
    const owner_pod = String(d?.owner_pod || "").trim();
    if (!["pod1_newton_rewards", "pod2_web3_cso", "pod3_ux_comms"].includes(owner_pod)) {
      return { ok: false, status: 400, code: "INVALID_OWNER_POD", pii_bytes: 0 };
    }
    const reason = sanitizeContributionText(String(d?.reason || ""), 280);
    if (!reason || reason.includes("@") || /^[a-f0-9]{64}$/i.test(reason)) {
      return { ok: false, status: 400, code: "INVALID_REASON", pii_bytes: 0 };
    }
    const decided_at = String(d?.decided_at || "").trim();
    if (!decided_at) {
      return { ok: false, status: 400, code: "MISSING_DECIDED_AT", pii_bytes: 0 };
    }
    const pr_ref = String(d?.pr_ref || "").trim();

    const canonicalDisp = {
      decided_at,
      decision,
      kzn_id: kid,
      owner_pod,
      pr_ref,
      reason,
    };

    // Verify HMAC over sorted-key JSON
    const sortedKeys = Object.keys(canonicalDisp).sort();
    const sortedObj = {};
    for (const k of sortedKeys) sortedObj[k] = canonicalDisp[k];
    const hmacInput = JSON.stringify({ disposition: sortedObj, mode: "stage2_disposition", ts });
    const expected = createHmac("sha256", secret).update(hmacInput, "utf8").digest();
    if (!timingSafeEqual(Buffer.from(providedHex, "hex"), expected)) {
      return { ok: false, status: 401, code: "ERR_STAGE2_HMAC_INVALID", pii_bytes: 0 };
    }

    const kidLower = kid.toLowerCase();
    _stage2DispositionIndex.set(kidLower, canonicalDisp);

    let persisted = false;
    if (kvCfg) {
      try {
        const res = await kvWriteJson(kvCfg, "contrib:stage2:" + kidLower, canonicalDisp, CLAIM_COMMITMENT_TTL_SEC);
        persisted = res?.ok === true || res === true || res?.ok === true;
      } catch {}
    } else if (dualCmd) {
      try {
        const res = await dualCmd("SET", "contrib:stage2:" + kidLower, JSON.stringify(canonicalDisp), "EX", CLAIM_COMMITMENT_TTL_SEC);
        persisted = Boolean(res);
      } catch {}
    }

    if (!persisted) {
      _stage2DispositionIndex.delete(kidLower);
      return { ok: false, status: 503, code: "ERR_STAGE2_DISPOSITION_PERSIST_FAILED", error: "Stateful Stage-2 disposition persistence failed; retry.", persisted: false, pii_bytes: 0 };
    }

    _statusVerdictCache.clear();
    return { ok: true, status: 200, kzn_id: kid, decision: canonicalDisp.decision, persisted: true, pii_bytes: 0 };
  }

  if (mode === "stage1_verdict") {"""

edit_file("api/contributions.js", old_stage1, new_stage1)

# 3f. Add stage2_disposition hydration in verifyClaimOrReceiptStatus
old_hydrate = r"""  if (stage1Verdict && typeof stage1Verdict === "object") {
    effStage = stage1Verdict.ok ? "stage1_graded_pass" : "stage1_graded_fail";
    effStageCode = stage1Verdict.ok ? "STAGE1_GRADED_PASS" : "STAGE1_GRADED_FAIL";
    effStageIndex = 1;
    effFeedback = stage1Verdict;
  }"""

new_hydrate = r"""  if (stage1Verdict && typeof stage1Verdict === "object") {
    effStage = stage1Verdict.ok ? "stage1_graded_pass" : "stage1_graded_fail";
    effStageCode = stage1Verdict.ok ? "STAGE1_GRADED_PASS" : "STAGE1_GRADED_FAIL";
    effStageIndex = 1;
    effFeedback = stage1Verdict;
  }

  // Wave R25 Stage-2: Hydrate disposition from _stage2DispositionIndex / kvReadJson / dualCmd
  let stage2Disposition = null;
  if (verdictKzn) {
    const kidLower = verdictKzn.toLowerCase();
    stage2Disposition = _stage2DispositionIndex.get(kidLower) || null;
    if (!stage2Disposition && kvCfg) {
      try {
        const sr = await kvReadJson(kvCfg, "contrib:stage2:" + kidLower);
        if (sr.ok && sr.value && typeof sr.value === "object") stage2Disposition = sr.value;
      } catch {}
    }
    if (!stage2Disposition && dualCmd) {
      try {
        const rawS = await dualCmd("GET", "contrib:stage2:" + kidLower);
        const parsedS = typeof rawS === "string" ? JSON.parse(rawS) : rawS;
        if (parsedS && typeof parsedS === "object") stage2Disposition = parsedS;
      } catch {}
    }
  }

  if (stage2Disposition && typeof stage2Disposition === "object") {
    const decision = String(stage2Disposition.decision || "").toUpperCase();
    effStage = "stage2_" + decision.toLowerCase();
    effStageCode = "STAGE2_" + decision;
    effStageIndex = 2;
  }"""

edit_file("api/contributions.js", old_hydrate, new_hydrate)

# 3g. Add stage2_disposition to return object
old_return = r"""    ...(stage1Verdict && typeof stage1Verdict === "object" ? { stage1_verdict: stage1Verdict } : {}),"""

new_return = r"""    ...(stage1Verdict && typeof stage1Verdict === "object" ? { stage1_verdict: stage1Verdict } : {}),
    ...(stage2Disposition && typeof stage2Disposition === "object" ? { stage2_disposition: stage2Disposition } : {}),"""

edit_file("api/contributions.js", old_return, new_return)

print("All Stage-2 edits complete.")
