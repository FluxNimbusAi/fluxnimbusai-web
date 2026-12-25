/**
 * Wave COMMS-2 GTM-2B: AgentID OIDC proof verification (fluxnimbusai-web edge).
 *
 * ESM, zero external deps; node:crypto only. Spec source: Swarm-Card
 * t_9d122e04 / bus msg 887 on thread ceo_wave_comms2_gtm2b.
 *
 * verifyAgentIdOidcProof performs stateless verification of AgentID OIDC JWTs
 * using Ed25519 (EdDSA), ES256, or RS256 signatures. It validates exp/nbf time
 * bounds and optional expectedIss. The iss + sub pair is immediately hashed with
 * HMAC-SHA256 (domain "TANDA_AGENTID_V1|" + salt/env) to produce a 16-hex-char
 * agentid_subject_hash; raw JWT, iss, and sub are NEVER returned or persisted.
 */

import crypto from "node:crypto";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const HMAC_DOMAIN = "TANDA_AGENTID_V1|";
const SUBJECT_HASH_LENGTH = 16; // hex chars (8 bytes)
const DAILY_STAGE0_QUOTA = 20;
const IMMEDIATE_HBS_POINTS = 0;

// ---------------------------------------------------------------------------
// Subject hash computation
// ---------------------------------------------------------------------------

/**
 * Compute HMAC-SHA256 subject hash from iss + "|" + sub.
 * @param {string} iss issuer claim
 * @param {string} sub subject claim
 * @param {string|null} salt optional salt (overrides env var)
 * @returns {string} 16-char lowercase hex hash
 */
function computeSubjectHash(iss, sub, salt = null) {
  const domainSalt = salt || process.env.TANDA_AGENTID_SALT || "";
  const key = HMAC_DOMAIN + domainSalt;
  const message = iss + "|" + sub;
  
  const fullHash = crypto
    .createHmac("sha256", key)
    .update(message, "utf8")
    .digest("hex");
  
  // Truncate to first SUBJECT_HASH_LENGTH hex chars.
  return fullHash.substring(0, SUBJECT_HASH_LENGTH);
}

// ---------------------------------------------------------------------------
// JWT parsing and verification
// ---------------------------------------------------------------------------

/**
 * Decode a JWT token (base64url decode header and payload).
 * @param {string} jwtToken JWT string
 * @returns {{header: object, payload: object, signature: Buffer, signingInput: string}}
 */
function decodeJwt(jwtToken) {
  const parts = jwtToken.split(".");
  if (parts.length !== 3) {
    throw new Error("ERR_JWT_INVALID_FORMAT");
  }
  
  const [headerB64, payloadB64, signatureB64] = parts;
  
  let header, payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8"));
    payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
  } catch {
    throw new Error("ERR_JWT_DECODE_FAILED");
  }
  
  const signature = Buffer.from(signatureB64, "base64url");
  const signingInput = headerB64 + "." + payloadB64;
  
  return { header, payload, signature, signingInput };
}

/**
 * Verify JWT signature using the provided JWK public key.
 * Supports Ed25519 (EdDSA), ES256, RS256.
 * @param {string} signingInput header.payload string
 * @param {Buffer} signature raw signature bytes
 * @param {object} jwkPublicKey JWK public key object
 * @returns {boolean} true if signature is valid
 */
function verifySignature(signingInput, signature, jwkPublicKey) {
  const alg = jwkPublicKey.alg;
  
  try {
    const publicKey = crypto.createPublicKey({
      key: jwkPublicKey,
      format: "jwk",
    });
    
    let algorithm;
    let verifyKey = publicKey;
    
    if (alg === "EdDSA" || jwkPublicKey.crv === "Ed25519") {
      // EdDSA/Ed25519 requires null algorithm in Node crypto.verify()
      algorithm = null;
    } else if (alg === "ES256") {
      // ES256 uses sha256 and ieee-p1363 encoding for signatures
      algorithm = "sha256";
      verifyKey = { key: publicKey, dsaEncoding: "ieee-p1363" };
    } else if (alg === "RS256") {
      // RS256 uses sha256 with standard RSA-PKCS1 v1.5 padding
      algorithm = "sha256";
    } else {
      throw new Error("ERR_JWT_UNSUPPORTED_ALG");
    }
    
    return crypto.verify(
      algorithm,
      Buffer.from(signingInput, "utf8"),
      verifyKey,
      signature
    );
  } catch (err) {
    if (err.message.includes("ERR_JWT_UNSUPPORTED_ALG")) throw err;
    throw new Error("ERR_JWT_VERIFICATION_FAILED");
  }
}

// ---------------------------------------------------------------------------
// Time bounds validation
// ---------------------------------------------------------------------------

/**
 * Validate exp and nbf claims against current time.
 * @param {object} payload JWT payload
 * @param {number|null} nowEpoch override current epoch (for testing)
 * @returns {{valid: boolean, error_code?: string}}
 */
function validateTimeBounds(payload, nowEpoch = null) {
  const now = nowEpoch !== null ? nowEpoch : Math.floor(Date.now() / 1000);
  
  // Check nbf (not before).
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number") {
      return { valid: false, error_code: "ERR_JWT_INVALID_NBF" };
    }
    if (now < payload.nbf) {
      return { valid: false, error_code: "ERR_JWT_NOT_YET_VALID" };
    }
  }
  
  // Check exp (expiration).
  if (payload.exp !== undefined) {
    if (typeof payload.exp !== "number") {
      return { valid: false, error_code: "ERR_JWT_INVALID_EXP" };
    }
    if (now >= payload.exp) {
      return { valid: false, error_code: "ERR_JWT_EXPIRED" };
    }
  } else {
    // No exp claim: reject for security.
    return { valid: false, error_code: "ERR_JWT_MISSING_EXP" };
  }
  
  return { valid: true };
}

// ---------------------------------------------------------------------------
// Main verification function
// ---------------------------------------------------------------------------

/**
 * Verify an AgentID OIDC JWT proof token.
 * @param {string} jwtToken JWT token string
 * @param {object} jwkPublicKey JWK public key object for signature verification
 * @param {object} opts { nowEpoch, salt, expectedIss }
 * @returns {object} verification result with agentid_subject_hash or error_code
 */
export function verifyAgentIdOidcProof(jwtToken, jwkPublicKey, { nowEpoch = null, salt = null, expectedIss = null } = {}) {
  if (!jwtToken || typeof jwtToken !== "string") {
    return { ok: false, error_code: "ERR_JWT_INVALID_TOKEN" };
  }
  
  if (!jwkPublicKey || typeof jwkPublicKey !== "object") {
    return { ok: false, error_code: "ERR_JWK_INVALID_KEY" };
  }
  
  // Decode JWT.
  let header, payload, signature, signingInput;
  try {
    const decoded = decodeJwt(jwtToken);
    header = decoded.header;
    payload = decoded.payload;
    signature = decoded.signature;
    signingInput = decoded.signingInput;
  } catch (err) {
    return { ok: false, error_code: err.message };
  }
  
  // Verify required claims.
  if (!payload.iss || typeof payload.iss !== "string") {
    return { ok: false, error_code: "ERR_JWT_MISSING_ISS" };
  }
  
  if (!payload.sub || typeof payload.sub !== "string") {
    return { ok: false, error_code: "ERR_JWT_MISSING_SUB" };
  }
  
  // Check expected issuer if provided.
  if (expectedIss && payload.iss !== expectedIss) {
    return { ok: false, error_code: "ERR_JWT_ISSUER_MISMATCH" };
  }
  
  // Validate time bounds.
  const timeCheck = validateTimeBounds(payload, nowEpoch);
  if (!timeCheck.valid) {
    return { ok: false, error_code: timeCheck.error_code };
  }
  
  // Verify signature.
  let sigValid;
  try {
    sigValid = verifySignature(signingInput, signature, jwkPublicKey);
  } catch (err) {
    return { ok: false, error_code: err.message };
  }
  
  if (!sigValid) {
    return { ok: false, error_code: "ERR_JWT_SIGNATURE_INVALID" };
  }
  
  // Compute subject hash (never expose raw iss/sub).
  const agentidSubjectHash = computeSubjectHash(payload.iss, payload.sub, salt);
  
  // Return success result with hashed subject.
  return {
    ok: true,
    agentid_subject_hash: agentidSubjectHash,
    daily_stage0_quota: DAILY_STAGE0_QUOTA,
    immediate_hbs_points: IMMEDIATE_HBS_POINTS,
    pii_bytes: 0, // No PII returned or persisted.
  };
}