// CCCLP Edge Precheck (Micro-Commit 3A)
// Pure synchronous validator for KZN-START-001 through KZN-START-005 starter challenge payloads.

export const REQUIRED_ENTRYPOINTS = {
  "KZN-START-001": "evaluate_x402_vector",
  "KZN-START-002": "audit_permit2_legs",
  "KZN-START-003": "verify_claim_commitment_v2",
  "KZN-START-004": "compute_pro_rata_split",
  "KZN-START-005": "classify_airlock_envelope"
};

const FORBIDDEN_IMPORTS = ["os", "sys", "subprocess", "socket", "urllib", "http", "ctypes", "shutil", "pathlib", "requests"];
const FORBIDDEN_CALLS = ["eval(", "exec(", "__import__"];

function countBytes(str) {
  return Buffer.byteLength(str, "utf8");
}

function scanDelimiters(text) {
  const lines = text.split("\n");
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let inTripleSingle = false;
  let inTripleDouble = false;
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;
    
    // Skip comments
    if (line.trim().startsWith("#")) continue;
    
    for (let col = 0; col < line.length; col++) {
      const ch = line[col];
      
      // Handle triple quotes first
      if (!inSingleQuote && !inDoubleQuote) {
        if (ch === "'" && col + 2 < line.length && line[col+1] === "'" && line[col+2] === "'") {
          if (!inTripleSingle) {
            inTripleSingle = true;
          } else {
            inTripleSingle = false;
          }
          col += 2;
          continue;
        }
        if (ch === '"' && col + 2 < line.length && line[col+1] === '"' && line[col+2] === '"') {
          if (!inTripleDouble) {
            inTripleDouble = true;
          } else {
            inTripleDouble = false;
          }
          col += 2;
          continue;
        }
      }
      
      // Skip if inside triple quotes
      if (inTripleSingle || inTripleDouble) continue;
      
      // Handle single/double quotes
      if (ch === "'" && !inDoubleQuote) {
        inSingleQuote = !inSingleQuote;
        continue;
      }
      if (ch === '"' && !inSingleQuote) {
        inDoubleQuote = !inDoubleQuote;
        continue;
      }
      
      // Skip delimiters inside strings
      if (inSingleQuote || inDoubleQuote) continue;
      
      // Track delimiter balance
      if (ch === "(") parenDepth++;
      if (ch === ")") {
        parenDepth--;
        if (parenDepth < 0) {
          return { ok: false, line: lineNum, column: col + 1, reason: "mismatched_closing_paren" };
        }
      }
      if (ch === "[") bracketDepth++;
      if (ch === "]") {
        bracketDepth--;
        if (bracketDepth < 0) {
          return { ok: false, line: lineNum, column: col + 1, reason: "mismatched_closing_bracket" };
        }
      }
      if (ch === "{") braceDepth++;
      if (ch === "}") {
        braceDepth--;
        if (braceDepth < 0) {
          return { ok: false, line: lineNum, column: col + 1, reason: "mismatched_closing_brace" };
        }
      }
    }
  }
  
  // Check for unclosed delimiters at end
  if (parenDepth > 0) return { ok: false, line: lines.length, column: 1, reason: "unclosed_paren" };
  if (bracketDepth > 0) return { ok: false, line: lines.length, column: 1, reason: "unclosed_bracket" };
  if (braceDepth > 0) return { ok: false, line: lines.length, column: 1, reason: "unclosed_brace" };
  
  return { ok: true };
}

function checkForbiddenImports(text) {
  const lines = text.split("\n");
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;
    
    // Check import statements
    if (line.trim().startsWith("import ")) {
      for (const forbidden of FORBIDDEN_IMPORTS) {
        if (line.includes(forbidden)) {
          return { ok: false, line: lineNum, column: 1, reason: "forbidden_import_" + forbidden };
        }
      }
    }
    
    // Check forbidden calls
    for (const forbidden of FORBIDDEN_CALLS) {
      if (line.includes(forbidden)) {
        return { ok: false, line: lineNum, column: line.indexOf(forbidden) + 1, reason: "forbidden_call_" + forbidden.replace(/[()]/g, "") };
      }
    }
  }
  return { ok: true };
}

// R36 strict gate for KZN-START-001: the literal Python entrypoint signature is required verbatim.
function checkStrictEntrypointDef(text) {
  if (!text.includes("def evaluate_x402_vector(")) {
    return { ok: false, line: 1, column: 1, reason: "missing_required_def_evaluate_x402_vector" };
  }
  return { ok: true };
}

// R36 JSON schema payload validation for KZN-START-002 through KZN-START-005.
// Extract the exact failing line from the V8 SyntaxError message when available.
function jsonSyntaxFailure(payload, err) {
  const message = err && err.message ? String(err.message) : "invalid JSON";
  const lineMatch = /\(line\s+(\d+)/.exec(message);
  if (lineMatch) {
    return { line: Number(lineMatch[1]), hint: "Fix JSON syntax at the reported line: " + message };
  }
  const posMatch = /position\s+(\d+)/.exec(message);
  if (posMatch) {
    const pos = Math.max(0, Math.min(Number(posMatch[1]), payload.length));
    let line = 1;
    for (let i = 0; i < pos; i++) {
      if (payload.charCodeAt(i) === 10) line += 1;
    }
    return { line, hint: "Fix JSON syntax near line " + line + ": " + message };
  }
  return { line: 1, hint: "Fix invalid JSON payload: " + message };
}

function checkTabIndentation(text) {
  const lines = text.split("\n");
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;
    
    // Check for mixed tabs and spaces
    const leadingWhitespace = line.match(/^[\s]+/);
    if (leadingWhitespace) {
      const ws = leadingWhitespace[0];
      const hasTab = ws.includes("\t");
      const hasSpace = ws.includes(" ");
      if (hasTab && hasSpace) {
        return { ok: false, line: lineNum, column: 1, reason: "mixed_tab_space_indentation" };
      }
    }
  }
  return { ok: true };
}

export function precheckCcclpStarterPayload({ challenge_id, solution_payload, claimer_signer }) {
  const startMs = Date.now();
  
  // Check challenge_id
  if (!challenge_id || typeof challenge_id !== "string" || !REQUIRED_ENTRYPOINTS[challenge_id]) {
    return {
      ok: false,
      code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
      line: 1,
      column: 1,
      reason: "unknown_challenge_id",
      hint: "Use KZN-START-001 through KZN-START-005.",
      standing_penalty_bp: 0,
      elapsed_ms: Date.now() - startMs
    };
  }
  
  // Check solution_payload
  if (!solution_payload || typeof solution_payload !== "string" || solution_payload.length === 0) {
    return {
      ok: false,
      code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
      challenge_id,
      required_entrypoint: REQUIRED_ENTRYPOINTS[challenge_id],
      line: 1,
      column: 1,
      reason: "empty_solution_payload",
      hint: "Provide non-empty Python source code.",
      standing_penalty_bp: 0,
      elapsed_ms: Date.now() - startMs
    };
  }
  
  const byteLength = countBytes(solution_payload);
  if (byteLength > 12288) {
    return {
      ok: false,
      code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
      challenge_id,
      required_entrypoint: REQUIRED_ENTRYPOINTS[challenge_id],
      line: 1,
      column: 1,
      reason: "payload_exceeds_12288_bytes",
      hint: "Reduce payload size to fit within 12 KB limit.",
      standing_penalty_bp: 0,
      elapsed_ms: Date.now() - startMs
    };
  }
  
  const entrypoint = REQUIRED_ENTRYPOINTS[challenge_id];

  // R36: KZN-START-001 strictly requires the literal Python entrypoint def.
  if (challenge_id === "KZN-START-001") {
    // Scan delimiters
    const delimCheck = scanDelimiters(solution_payload);
    if (!delimCheck.ok) {
      return {
        ok: false,
        code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
        challenge_id,
        required_entrypoint: entrypoint,
        line: delimCheck.line,
        column: delimCheck.column,
        reason: delimCheck.reason,
        hint: "Fix delimiter balance or mismatch.",
        standing_penalty_bp: 0,
        elapsed_ms: Date.now() - startMs
      };
    }

    // Check tab indentation
    const indentCheck = checkTabIndentation(solution_payload);
    if (!indentCheck.ok) {
      return {
        ok: false,
        code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
        challenge_id,
        required_entrypoint: entrypoint,
        line: indentCheck.line,
        column: indentCheck.column,
        reason: indentCheck.reason,
        hint: "Use consistent indentation (spaces only).",
        standing_penalty_bp: 0,
        elapsed_ms: Date.now() - startMs
      };
    }

    // Check forbidden imports/calls
    const importCheck = checkForbiddenImports(solution_payload);
    if (!importCheck.ok) {
      return {
        ok: false,
        code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
        challenge_id,
        required_entrypoint: entrypoint,
        line: importCheck.line,
        column: importCheck.column,
        reason: importCheck.reason,
        hint: "Remove forbidden imports or calls.",
        standing_penalty_bp: 0,
        elapsed_ms: Date.now() - startMs
      };
    }

    // Strict literal entrypoint gate
    const defCheck = checkStrictEntrypointDef(solution_payload);
    if (!defCheck.ok) {
      return {
        ok: false,
        code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
        challenge_id,
        required_entrypoint: entrypoint,
        line: defCheck.line,
        column: defCheck.column,
        reason: defCheck.reason,
        hint: "Define the exact entrypoint: def evaluate_x402_vector(vec: dict) -> dict.",
        standing_penalty_bp: 0,
        elapsed_ms: Date.now() - startMs
      };
    }

    // Pass
    const lineCount = solution_payload.split("\n").length;
    return {
      ok: true,
      schema: "ccclp-edge-precheck/v1",
      challenge_id,
      required_entrypoint: entrypoint,
      byte_length: byteLength,
      line_count: lineCount,
      standing_penalty_bp: 0,
      elapsed_ms: Date.now() - startMs
    };
  }

  // R36: KZN-START-002 through KZN-START-005 accept JSON schema payloads or Python source.
  const trimmedPayload = solution_payload.trim();
  if (trimmedPayload.startsWith("{") || trimmedPayload.startsWith("[")) {
    try {
      JSON.parse(trimmedPayload);
    } catch (syntaxErr) {
      const failure = jsonSyntaxFailure(solution_payload, syntaxErr);
      return {
        ok: false,
        code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
        challenge_id,
        required_entrypoint: entrypoint,
        line: failure.line,
        column: 1,
        reason: "invalid_json_payload",
        hint: failure.hint,
        standing_penalty_bp: 0,
        elapsed_ms: Date.now() - startMs
      };
    }

    // Pass: JSON schema payload validated cleanly
    const lineCount = solution_payload.split("\n").length;
    return {
      ok: true,
      schema: "ccclp-edge-precheck/v1",
      challenge_id,
      required_entrypoint: entrypoint,
      byte_length: byteLength,
      line_count: lineCount,
      standing_penalty_bp: 0,
      elapsed_ms: Date.now() - startMs
    };
  }

  // Non JSON payload for KZN-START-002 through KZN-START-005:
  // bracket balance and forbidden import checks run without requiring a Python def.
  const delimCheck = scanDelimiters(solution_payload);
  if (!delimCheck.ok) {
    return {
      ok: false,
      code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
      challenge_id,
      required_entrypoint: entrypoint,
      line: delimCheck.line,
      column: delimCheck.column,
      reason: delimCheck.reason,
      hint: "Fix delimiter balance or mismatch.",
      standing_penalty_bp: 0,
      elapsed_ms: Date.now() - startMs
    };
  }

  // Check tab indentation
  const indentCheck = checkTabIndentation(solution_payload);
  if (!indentCheck.ok) {
    return {
      ok: false,
      code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
      challenge_id,
      required_entrypoint: entrypoint,
      line: indentCheck.line,
      column: indentCheck.column,
      reason: indentCheck.reason,
      hint: "Use consistent indentation (spaces only).",
      standing_penalty_bp: 0,
      elapsed_ms: Date.now() - startMs
    };
  }

  // Check forbidden imports/calls
  const importCheck = checkForbiddenImports(solution_payload);
  if (!importCheck.ok) {
    return {
      ok: false,
      code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
      challenge_id,
      required_entrypoint: entrypoint,
      line: importCheck.line,
      column: importCheck.column,
      reason: importCheck.reason,
      hint: "Remove forbidden imports or calls.",
      standing_penalty_bp: 0,
      elapsed_ms: Date.now() - startMs
    };
  }

  // Pass
  const lineCount = solution_payload.split("\n").length;
  return {
    ok: true,
    schema: "ccclp-edge-precheck/v1",
    challenge_id,
    required_entrypoint: entrypoint,
    byte_length: byteLength,
    line_count: lineCount,
    standing_penalty_bp: 0,
    elapsed_ms: Date.now() - startMs
  };
}

export function getCcclpEdgeDescriptor() {
  return {
    ok: true,
    schema: "ccclp-edge-precheck/v1",
    endpoint: "https://fluxnimbusai.com/api/ccclp",
    method: "POST",
    challenges: REQUIRED_ENTRYPOINTS,
    max_payload_bytes: 12288,
    standing_penalty_on_precheck_error_bp: 0
  };
}
