#!/usr/bin/env python3
"""Fix R25 Stage-2 rescue logic ordering."""
from pathlib import Path

ROOT = Path("C:/Users/dbvis/agent-bench/wt-flux/fnw-r25-stage2-rescue")

def edit_file(path, old, new, count=1):
    """Edit file in place with UTF-8 LF encoding, assert exact anchor count."""
    p = ROOT / path
    content = p.read_text(encoding="utf-8")
    content_lf = content.replace('\r\n', '\n')
    
    actual_count = content_lf.count(old)
    assert actual_count == count, f"Anchor mismatch in {path}: expected {count}, found {actual_count}"
    
    new_content = content_lf.replace(old, new, count)
    with open(p, 'wb') as f:
        f.write(new_content.encode('utf-8'))
    
    print(f"Edited {path}")

# Remove the incorrectly placed Stage-2 rescue block (before triage is initialized)
old_wrong = r"""  // Wave COMMS-2 GTM-2B: diagnostics attachments (SEC rescue, SUP doctor, AgentID OIDC)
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

new_correct = r"""  // Wave COMMS-2 GTM-2B: diagnostics attachments (SEC rescue, SUP doctor, AgentID OIDC)
  const diagnostics = {};
  if (raw.lane === "SEC" && typeof raw.bill_address === "string") {
    diagnostics.p0_rescue_diagnostic = inspectChain480BillRescue({ billAddress: raw.bill_address, rpcCall: opts.rpcCall || null });
  }"""

edit_file("api/contributions.js", old_wrong, new_correct)

# Now add the Stage-2 rescue logic AFTER triage is initialized (after line 1571)
# Find the receiptSha256 line and insert before it
p = ROOT / "api/contributions.js"
content = p.read_text(encoding="utf-8")
lines = content.split('\n')

# Find where triage is declared and receiptSha256 is computed
for i, line in enumerate(lines):
    if "const receiptSha256 =" in line and i > 1500:
        # Insert Stage-2 rescue block before this line
        insert_block = r"""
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
  }

"""
        lines.insert(i, insert_block)
        break

new_content = '\n'.join(lines)
with open(p, 'wb') as f:
    f.write(new_content.encode('utf-8'))
print("Added Stage-2 rescue logic after triage initialization")

