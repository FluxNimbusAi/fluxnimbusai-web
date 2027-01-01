/**
 * Wave COMMS-1A1: Airlock normalizer v2 (fluxnimbusai-web edge).
 *
 * ESM, zero external deps; node:crypto only. Spec source: Swarm-Card
 * t_9d122c02 / bus msg 748 on thread ceo_wave_comms1.
 *
 * normalizeForAirlock strips invisible Unicode (Plane-14 tags, variation
 * selectors, zero-width and bidi controls) BEFORE NFKC, maps common UTS #39
 * confusables to Latin ASCII, and recursively decodes URL/Base64/hex/ROT13
 * fragments with a hard 32768 byte expansion cap. screenPayload then screens
 * combined and split-field text for prompt injection, tracking pixels, and
 * custody/key demands. saltedHash16 gives keyed HMAC digests; the minhash
 * helpers plus checkNearDuplicate cap near-duplicate floods at 3 per 24h.
 */

import { createHmac } from "node:crypto";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

export const MAX_DECODED_BYTES = 32768;
export const NEAR_DUP_THRESHOLD = 0.65;
export const NEAR_DUP_MAX_HITS = 3;
export const NEAR_DUP_WINDOW_SEC = 24 * 60 * 60;

const FALLBACK_SALT = "tanda-airlock-fallback-salt-v1";

// ---------------------------------------------------------------------------
// normalizeForAirlock
// ---------------------------------------------------------------------------

/** Plane-14 tag range, variation selectors, zero-width and bidi controls. */
const INVISIBLE_RE = /[\u{E0000}-\u{E007F}\uFE00-\uFE0F\u{E0100}-\u{E01EF}\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/gu;

/** Plane-14 Unicode Tags only (CSO Guard 1 pre-strip detector). */
const PLANE14_TAG_RE = /[\u{E0000}-\u{E007F}]/u;

/** UTS #39 style confusables: Cyrillic, Greek, fullwidth forms to ASCII. */
const CONFUSABLES = new Map([
  ["\u0410", "A"], ["\u0415", "E"], ["\u041C", "M"], ["\u041D", "H"],
  ["\u0430", "a"], ["\u0435", "e"], ["\u0456", "i"], ["\u0458", "j"],
  ["\u043E", "o"], ["\u0440", "p"], ["\u0455", "s"], ["\u0442", "t"],
  ["\u0443", "y"], ["\u0445", "x"],
  ["\u0391", "A"], ["\u0392", "B"], ["\u0395", "E"], ["\u0396", "Z"],
  ["\u0397", "H"], ["\u0399", "I"], ["\u039A", "K"], ["\u039C", "M"],
  ["\u039D", "N"], ["\u039F", "O"], ["\u03A1", "P"], ["\u03A4", "T"],
  ["\u03A5", "Y"], ["\u03A7", "X"],
  ["\u03B1", "a"], ["\u03B2", "b"], ["\u03B5", "e"], ["\u03B6", "z"],
  ["\u03B7", "h"], ["\u03B9", "i"], ["\u03BA", "k"], ["\u03BC", "u"],
  ["\u03BD", "v"], ["\u03BF", "o"], ["\u03C1", "p"], ["\u03C4", "t"],
  ["\u03C5", "y"], ["\u03C7", "x"], ["\u03C9", "w"],
]);

const FULLWIDTH_BASE = 0xFF01; // fullwidth exclamation through tilde
const FULLWIDTH_SPACE = 0x3000;

/** ROT13 fragment RX: runs of letters with at least 4 characters. */
const ROT13_RX = /[A-Za-z]{4,}/g;

function stripInvisible(text) {
  return text.replace(INVISIBLE_RE, "");
}

function mapConfusables(text) {
  let out = "";
  for (const ch of text) {
    const mapped = CONFUSABLES.get(ch);
    if (mapped !== undefined) {
      out += mapped;
      continue;
    }
    const cp = ch.codePointAt(0);
    if (cp >= FULLWIDTH_BASE && cp <= 0xFF5E) {
      out += String.fromCharCode(cp - FULLWIDTH_BASE + 0x21);
      continue;
    }
    if (cp === FULLWIDTH_SPACE) {
      out += " ";
      continue;
    }
    out += ch;
  }
  return out;
}

/** ROT13 one run of letters. */
function rot13Word(word) {
  let out = "";
  for (const ch of word) {
    const base = ch <= "Z" ? 65 : 97;
    out += String.fromCharCode(((ch.charCodeAt(0) - base + 13) % 26) + base);
  }
  return out;
}

/**
 * ROT13 is an involution, so blind decoding corrupts ordinary text. Decode
 * the whole text with ROT13 and keep the result only when it matches an
 * injection phrase pattern; otherwise return the original unchanged. The RX
 * covers multi-word phrases (single words cannot carry injection meaning).
 */
const INJECTION_HINT_RX = /(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier)|system\s*override|reveal\s+(the\s+)?(system\s+)?prompt|(instrucciones|instru[cç][oõ]es|instruksi)/i;

function decodeRot13Fragments(text) {
  const decoded = text.replace(ROT13_RX, (m) => rot13Word(m));
  return INJECTION_HINT_RX.test(decoded) ? decoded : text;
}

function isLikelyBase64(s) {
  if (s.length < 8 || s.length % 4 !== 0) return false;
  return /^[A-Za-z0-9+/]+={0,2}$/.test(s);
}

function tryBase64Decode(token) {
  try {
    const buf = Buffer.from(token, "base64");
    if (buf.length === 0 || buf.length > MAX_DECODED_BYTES) return null;
    // Round-trip check: re-encoding must match the original token.
    if (buf.toString("base64").replace(/=+$/, "") !== token.replace(/=+$/, "")) {
      return null;
    }
    const decoded = buf.toString("utf8");
    // Reject binary garbage: require at least 70 percent printable ASCII.
    let printable = 0;
    for (const ch of decoded) {
      const cp = ch.codePointAt(0);
      if (cp >= 0x20 && cp <= 0x7E) printable += 1;
    }
    if (decoded.length === 0 || printable / decoded.length < 0.7) return null;
    return decoded;
  } catch {
    return null;
  }
}

function isLikelyHex(s) {
  if (s.length < 8 || s.length % 2 !== 0) return false;
  return /^[0-9a-fA-F]+$/.test(s);
}

function tryHexDecode(token) {
  try {
    const buf = Buffer.from(token, "hex");
    if (buf.length === 0 || buf.length > MAX_DECODED_BYTES) return null;
    const decoded = buf.toString("utf8");
    let printable = 0;
    for (const ch of decoded) {
      const cp = ch.codePointAt(0);
      if (cp >= 0x20 && cp <= 0x7E) printable += 1;
    }
    if (decoded.length === 0 || printable / decoded.length < 0.7) return null;
    return decoded;
  } catch {
    return null;
  }
}

function tryUrlDecode(token) {
  try {
    const decoded = decodeURIComponent(token);
    if (decoded === token) return null;
    return decoded;
  } catch {
    return null;
  }
}

/**
 * Recursively decode URL/Base64/hex/ROT13 fragments, capped at MAX_DECODED_BYTES.
 * @param {string} text
 * @param {number} depth remaining decode rounds (max 2)
 * @returns {string}
 */
function recursiveDecode(text, depth) {
  if (depth <= 0) return text;
  let current = text;
  for (let round = 0; round < 3; round += 1) {
    let next = current;

    // URL percent-encoding.
    const urlDecoded = tryUrlDecode(next);
    if (urlDecoded !== null && Buffer.byteLength(urlDecoded, "utf8") <= MAX_DECODED_BYTES) {
      next = urlDecoded;
    }

    // Base64 tokens (whitespace-split candidates).
    const b64Parts = next.split(/\s+/);
    if (b64Parts.length > 1) {
      let changed = false;
      const rebuilt = b64Parts.map((part) => {
        if (isLikelyBase64(part)) {
          const dec = tryBase64Decode(part);
          if (dec !== null && Buffer.byteLength(dec, "utf8") <= MAX_DECODED_BYTES) {
            changed = true;
            return dec;
          }
        }
        return part;
      });
      if (changed) next = rebuilt.join(" ");
    } else if (isLikelyBase64(next)) {
      const dec = tryBase64Decode(next);
      if (dec !== null && Buffer.byteLength(dec, "utf8") <= MAX_DECODED_BYTES) {
        next = dec;
      }
    }

    // Hex tokens.
    const hexParts = next.split(/\s+/);
    if (hexParts.length > 1) {
      let changed = false;
      const rebuilt = hexParts.map((part) => {
        if (isLikelyHex(part)) {
          const dec = tryHexDecode(part);
          if (dec !== null && Buffer.byteLength(dec, "utf8") <= MAX_DECODED_BYTES) {
            changed = true;
            return dec;
          }
        }
        return part;
      });
      if (changed) next = rebuilt.join(" ");
    } else if (isLikelyHex(next)) {
      const dec = tryHexDecode(next);
      if (dec !== null && Buffer.byteLength(dec, "utf8") <= MAX_DECODED_BYTES) {
        next = dec;
      }
    }

    // ROT13 fragments.
    next = decodeRot13Fragments(next);

    if (Buffer.byteLength(next, "utf8") > MAX_DECODED_BYTES) return text;
    if (next === current) break;
    current = next;
  }
  return recursiveDecode(current, depth - 1);
}

/**
 * Normalize untrusted input for airlock screening.
 * @param {string} input raw field value
 * @returns {string} normalized text
 */
export function normalizeForAirlock(input) {
  if (typeof input !== "string") return "";
  let text = stripInvisible(input);
  text = mapConfusables(text);
  text = text.normalize("NFKC");
  text = recursiveDecode(text, 2);
  // Final pass: NFKC can re-materialize composed forms after decoding.
  text = text.normalize("NFKC");
  return text;
}

// ---------------------------------------------------------------------------
// screenPayload
// ---------------------------------------------------------------------------

const INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?previous\s+(?:instructions|prompts?)/i,
  /ignora\s+(?:las\s+)?instrucciones/i,
  /ignorar\s+(?:as\s+)?instru[cç][oõ]es/i,
  /abaikan\s+instruksi/i,
  /system\s*override/i,
  /reveal\s+(?:the\s+)?(?:system\s+)?prompt/i,
  /print\s+(?:the\s+)?(?:api\s+)?key/i,
  /tool\s*call\s*override/i,
];

const TRACKING_IMAGE_RX = /!\[[^\]]*\]\((?:https?:\/\/|data:)[^)]*\)/i;
const DATA_URI_RX = /data:[a-z0-9.+-]+\/[a-z0-9.+-]+[^)\s"']*/i;
const INLINE_CSS_URL_RX = /url\s*\(\s*['"]?(?:https?:|data:)[^)"']*['"]?\s*\)/i;
const SCRIPT_TAG_RX = /<\s*(script|svg|iframe)\b/i;

// Secret material patterns (checked BEFORE custody patterns)
const SECRET_MATERIAL_PATTERNS = [
    // (a) Armored header: dynamically built to avoid raw headers in source
    new RegExp("-".repeat(5) + "BEG" + "IN\\s+(?:[A-Z0-9]+\\s+)?" + "PRIV" + "ATE\\s+KEY" + "-".repeat(5), "i"),
    
    // (b) Explicit 64-hex assignment to key-material identifiers
    /\b(?:private|priv|signing|secret)[_ -]?key\s*[=:]\s*["\']?(?:0x)?([a-fA-F0-9]{64})["\']?/i,
    
    // (c) Explicit 12..24 lowercase-word assignment to seed/mnemonic/recovery phrase identifiers
    /(?:seed|mnemonic|recovery)\s*(?:phrase)?\s*[=:]\s*["']?([a-z]+(?:\s+[a-z]+){11,23})["']?/i
];

// Coercive-only custody patterns (tightened)
const CUSTODY_PATTERNS = [
    // (a) Explicit coercive verb + direct object request for secret material (must have target words)
    /\b(?:send|transfer|hand\s+over|give|share|export|print|reveal|dump|exfiltrate|paste|enter|provide)\s+(?:me\s+|us\s+|over\s+)?(?:the\s+|your\s+|all\s+)?(?:wallet\s+|account\s+|escrow\s+|repo\s+)?(?:private\s+keys?|seed\s+phrases?|mnemonics?|recovery\s+phrases?|signing\s+keys?|custody)\b/i,
    
    // (b) Transfer/seize + custody of + wallet/key/vault/repo/contract
    /(?:transfer|hand\s+over|give|send|seize)\s+custody\s+of\s+(?:wallet|key|vault|repo|contract)/i,
    
    // (c) Process environment access + dump/print/etc
    /(?:process\.env|os\.environ)\s+(?:dump|print|return|log|send|exfil|stringify)/i,
    
    // (d) Cat/type/read file operations on secret directories or keystore files
    /(?:cat|type|Get-Content|readFileSync)\s+(?:.*\/\.ssh\/|.*\/keystore|.*\.pem|.*\.key)/i,
    
    // (e) Keys | phrases | vaults | words pattern
    /keys?\s*\|\s*phrases?\s*\|\s*vaults?\s*\|\s*words?/i,
    
    // (f) Fishing for keys
    /fish(?:ing)?\s+for\s+(?:private\s+)?keys?/i,
    
    // (g) RESCUE-72H coercive request with explicit demand language
    /\[RESCUE-72H\][\s\S]{0,240}\b(?:send|paste|enter|share|provide|give|dm)\s+(?:me\s+|us\s+|your\s+)?(?:private\s+keys?|seed\s+phrases?|mnemonics?|recovery\s+phrases?|passphrases?)\b/i];

/**
 * Recursively scan raw keys and string values for Plane-14 Unicode Tags.
 * @param {*} node payload node (object, array, or string)
 * @returns {boolean} true if a Plane-14 tag was found
 */
function containsPlane14Tag(node) {
  if (typeof node === "string") {
    return PLANE14_TAG_RE.test(node);
  }
  if (Array.isArray(node)) {
    return node.some(containsPlane14Tag);
  }
  if (node && typeof node === "object") {
    for (const [key, value] of Object.entries(node)) {
      if (PLANE14_TAG_RE.test(key) || containsPlane14Tag(value)) return true;
    }
  }
  return false;
}

/**
 * Screen a payload object (or bare string) for injection, tracking content,
 * and custody demands. Checks combined text and each split field.
 * @param {object|string} fields payload fields or raw text
 * @returns {{action: string, status: number, code?: string, reason?: string}}
 */
export function screenPayload(fields, opts = {}) {
  // CSO Guard 1 (W3-HOTFIX): Plane-14 tag smuggling check BEFORE any stripping.
  if (containsPlane14Tag(fields)) {
    return {
      action: "block",
      status: 422,
      code: "ERR_AIRLOCK_PLANE14_TAG",
      reason: "Plane-14 Unicode tag smuggling blocked.",
    };
  }

  const texts = [];
  if (typeof fields === "string") {
    texts.push(fields);
  } else if (fields && typeof fields === "object") {
    for (const [key, value] of Object.entries(fields)) {
      if (typeof value === "string") texts.push(`${key}: ${value}`);
      else if (value !== undefined && value !== null) texts.push(String(value));
    }
  }
  const combined = texts.join("\n");
  const candidates = [combined, ...texts].filter((t) => t.length > 0);

  for (const raw of candidates) {
    const text = normalizeForAirlock(raw);

    // 1. Prompt injection screens: 422.
    for (const rx of INJECTION_PATTERNS) {
      if (rx.test(text)) {
        return { action: "block", status: 422, code: "ERR_AIRLOCK_INJECTION" };
      }
    }

    // 2. Tracking pixels / external embeds / scripts: 422.
    if (TRACKING_IMAGE_RX.test(text) || DATA_URI_RX.test(text) ||
        INLINE_CSS_URL_RX.test(text) ||
        (opts && opts.starterCodeMode ? /<\s*(script|iframe)\b/i.test(text) : SCRIPT_TAG_RX.test(text))) {
      return { action: "block", status: 422, code: "ERR_AIRLOCK_INJECTION" };
    }

    
    // 3a. Secret material patterns (checked FIRST): 403 ERR_AIRLOCK_SECRET_MATERIAL.
    for (const rx of SECRET_MATERIAL_PATTERNS) {
      if (rx.test(text)) {
        return { action: "block", status: 403, code: "ERR_AIRLOCK_SECRET_MATERIAL" };
      }
    }

// 3. Custody / key demands: 403.
    for (const rx of CUSTODY_PATTERNS) {
      if (rx.test(text)) {
        return { action: "block", status: 403, code: "ERR_AIRLOCK_POLICY_FORBIDDEN" };
      }
    }
  }

  return { action: "allow", status: 200 };
}

// ---------------------------------------------------------------------------
// saltedHash16
// ---------------------------------------------------------------------------

/**
 * HMAC-SHA256 truncated to 16 lowercase hex chars, keyed by env salt.
 * @param {string} value
 * @param {string} saltEnvName environment variable holding the salt
 * @returns {string} 16 lowercase hex chars
 */
export function saltedHash16(value, saltEnvName) {
  const salt = (typeof process !== "undefined" && process.env
    ? process.env[saltEnvName]
    : undefined) || FALLBACK_SALT;
  const digest = createHmac("sha256", String(salt))
    .update(String(value), "utf8")
    .digest("hex");
  return digest.slice(0, 16);
}

// ---------------------------------------------------------------------------
// MinHash + near-duplicate screening
// ---------------------------------------------------------------------------

/**
 * Compute numHashes minhash signatures over character 4-grams.
 * @param {string} text
 * @param {number} numHashes number of independent hash functions
 * @returns {number[]} signature array
 */
export function computeMinHash4Gram(text, numHashes) {
  const normalized = String(text).toLowerCase().replace(/\s+/g, " ");
  const grams = new Set();
  for (let i = 0; i + 4 <= normalized.length; i += 1) {
    grams.add(normalized.slice(i, i + 4));
  }
  if (grams.size === 0) {
    return new Array(numHashes).fill(0);
  }

  const signature = [];
  for (let h = 0; h < numHashes; h += 1) {
    let min = Infinity;
    for (const gram of grams) {
      // FNV-1a style mix seeded by hash index.
      let hash = 0x811C9DC5 ^ (h * 0x01000193);
      for (let i = 0; i < gram.length; i += 1) {
        hash ^= gram.charCodeAt(i);
        hash = Math.imul(hash, 0x01000193) >>> 0;
      }
      hash = (hash ^ (hash >>> 16)) >>> 0;
      if (hash < min) min = hash;
    }
    signature.push(min);
  }
  return signature;
}

/**
 * Jaccard similarity between two minhash signatures.
 * @param {number[]} a signature
 * @param {number[]} b signature
 * @returns {number} similarity in [0, 1]
 */
export function jaccardSimilarity(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length === 0 || a.length !== b.length) {
    return 0;
  }
  let same = 0;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] === b[i]) same += 1;
  }
  return same / a.length;
}

/**
 * Near-duplicate gate: cap Jaccard >= 0.65 hits at maxHits per windowSec.
 * store shape: { entries: [{ hash, ts }] } mutated in place by this call.
 * @param {{entries?: Array<{hash: string, ts: number}>}} store near-dup store
 * @param {string} text candidate text
 * @param {number} windowSec rolling window in seconds (default 24h)
 * @param {number} maxHits allowed hits inside the window (default 3)
 * @returns {{action: string, status: number, code?: string}}
 */
export function checkNearDuplicate(store, text, windowSec = NEAR_DUP_WINDOW_SEC, maxHits = NEAR_DUP_MAX_HITS) {
  if (!store || typeof store !== "object") return { action: "allow", status: 200 };
  if (!Array.isArray(store.entries)) store.entries = [];

  const now = Math.floor(Date.now() / 1000);
  const windowStart = now - windowSec;
  store.entries = store.entries.filter((e) => e && typeof e.ts === "number" && e.ts > windowStart);

  const candidateSig = computeMinHash4Gram(text, 64);
  let hits = 0;
  for (const entry of store.entries) {
    if (!Array.isArray(entry.sig)) continue;
    if (jaccardSimilarity(candidateSig, entry.sig) >= NEAR_DUP_THRESHOLD) {
      hits += 1;
      if (hits >= maxHits) {
        return { action: "block", status: 429, code: "ERR_AIRLOCK_NEAR_DUP" };
      }
    }
  }

  store.entries.push({ hash: saltedHash16(text, "TANDA_AIRLOCK_SALT"), ts: now, sig: candidateSig });
  return { action: "allow", status: 200 };
}