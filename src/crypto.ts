import {
  createLocalJWKSet,
  jwtVerify,
  errors as joseErrors,
} from 'jose';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { normalizeHostname } from './route-matcher.js';
import type { Pass23EdgeJwtClaims } from './types.js';

export type JWK = import('jose', { with: { 'resolution-mode': 'import' } }).JWK;
export type JSONWebKeySet = import('jose', { with: { 'resolution-mode': 'import' } }).JSONWebKeySet;
export type JoseLocalJWKSet = import('jose', { with: { 'resolution-mode': 'import' } }).LocalJWKSet;

export type PqcSigningAlg = 'ML-DSA-87' | 'ML-DSA-65';
export type ClassicalSigningAlg = 'Ed25519' | 'EdDSA' | 'ES256';
export type SupportedSigningAlg = PqcSigningAlg | ClassicalSigningAlg;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const PQC_SESSION_TOKEN_PREFIX = 'v2pqc.';
const HKDF_SALT = encoder.encode('23pass-pqc-edge-session-v2');
const AES_GCM_IV_BYTES = 12;

const MAX_DERIVED_KEY_CACHE = 1024;
const derivedKeyCache = new Map<string, CryptoKey>();
const MAX_KEYLESS_PQC_CANDIDATES = 2;
const HAS_NODE_BUFFER = typeof Buffer !== 'undefined' && typeof Buffer.from === 'function';
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;
const CB_STATE_HASH_RE = /^[A-Za-z0-9_-]{43}$/;

export function toBase64Url(bytes: Uint8Array): string {
  if (HAS_NODE_BUFFER) {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64url');
  }
  const CHUNK = 8192;
  let binary = '';
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const slice = bytes.subarray(i, Math.min(i + CHUNK, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  const b64 = btoa(binary).replace(/\+/g, '-').replace(/\//g, '_');
  let end = b64.length;
  while (end > 0 && b64.charCodeAt(end - 1) === 61 /* '=' */) {
    end -= 1;
  }
  return end === b64.length ? b64 : b64.slice(0, end);
}

function base64UrlCharValue(code: number): number {
  if (code >= 65 && code <= 90) return code - 65; // A-Z -> 0..25
  if (code >= 97 && code <= 122) return code - 71; // a-z -> 26..51
  if (code >= 48 && code <= 57) return code + 4; // 0-9 -> 52..61
  if (code === 45) return 62; // '-'
  if (code === 95) return 63; // '_'
  return -1;
}

export function fromBase64Url(input: string): Uint8Array {
  if (
    typeof input !== 'string' ||
    input.length === 0 ||
    input.length % 4 === 1 ||
    !BASE64URL_RE.test(input)
  ) {
    throw new Error('Invalid canonical base64url string');
  }
  // RFC 4648 §3.5: Enforce zero unused trailing low bits on the final base64url character.
  const rem = input.length % 4;
  if (rem === 2 || rem === 3) {
    const lastVal = base64UrlCharValue(input.charCodeAt(input.length - 1));
    if ((rem === 2 && (lastVal & 0x0f) !== 0) || (rem === 3 && (lastVal & 0x03) !== 0)) {
      throw new Error('Invalid canonical base64url string');
    }
  }
  if (HAS_NODE_BUFFER) {
    const buf = Buffer.from(input, 'base64url');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  const padded =
    input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function isPqcSigningAlg(alg: unknown): alg is PqcSigningAlg {
  return alg === 'ML-DSA-87' || alg === 'ML-DSA-65';
}

export function isSupportedSigningAlg(alg: unknown): alg is SupportedSigningAlg {
  return (
    alg === 'ML-DSA-87' ||
    alg === 'ML-DSA-65' ||
    alg === 'Ed25519' ||
    alg === 'EdDSA' ||
    alg === 'ES256'
  );
}

function getMlDsaVerifier(alg: PqcSigningAlg) {
  return alg === 'ML-DSA-87' ? ml_dsa87 : ml_dsa65;
}

export interface CachedPqcPublicKey {
  alg: PqcSigningAlg;
  kid?: string;
  publicKey: Uint8Array;
}

export interface LocalJwkResolver {
  readonly joseResolver: JoseLocalJWKSet | null;
  readonly pqcKeys: readonly CachedPqcPublicKey[];
  readonly pqcKeysByKid: ReadonlyMap<string, CachedPqcPublicKey>;
}

function resolveMlDsaPublicKey(publicJwk: JWK): CachedPqcPublicKey | null {
  if (publicJwk.kty !== 'AKP' || !isPqcSigningAlg(publicJwk.alg)) {
    return null;
  }
  if (typeof publicJwk.pub !== 'string' || publicJwk.pub.length === 0) {
    return null;
  }
  const verifier = getMlDsaVerifier(publicJwk.alg);
  try {
    const publicKey = fromBase64Url(publicJwk.pub);
    if (publicKey.length !== verifier.lengths.publicKey) {
      return null;
    }
    return {
      alg: publicJwk.alg,
      kid: publicJwk.kid,
      publicKey,
    };
  } catch {
    return null;
  }
}

/**
 * Pre-builds a reusable local JWKS resolver supporting both RFC 9964 `ML-DSA-87` / `ML-DSA-65`
 * (`kty: "AKP"`) and classical `Ed25519` / `EdDSA` / `ES256` keys.
 */
export function createCachedLocalJwkSet(jwks: JSONWebKeySet): LocalJwkResolver {
  const classicalKeys: JWK[] = [];
  const pqcKeys: CachedPqcPublicKey[] = [];
  const pqcKeysByKid = new Map<string, CachedPqcPublicKey>();

  for (const key of jwks.keys) {
    if (key.kty === 'AKP' || isPqcSigningAlg(key.alg)) {
      const parsed = resolveMlDsaPublicKey(key);
      if (parsed) {
        pqcKeys.push(parsed);
        if (parsed.kid) {
          pqcKeysByKid.set(`${parsed.alg}:${parsed.kid}`, parsed);
        }
      }
    } else {
      classicalKeys.push(key);
    }
  }

  return {
    joseResolver: classicalKeys.length > 0 ? createLocalJWKSet({ keys: classicalKeys }) : null,
    pqcKeys,
    pqcKeysByKid,
  };
}

function isLocalJwkResolver(val: JSONWebKeySet | LocalJwkResolver): val is LocalJwkResolver {
  return typeof val === 'object' && val !== null && 'pqcKeys' in val && 'pqcKeysByKid' in val;
}

export type VerifyEdgeJwtErrorCode =
  | 'malformed'
  | 'expired'
  | 'invalid_signature'
  | 'invalid_audience'
  | 'invalid_issuer'
  | 'not_kyc_verified'
  | 'invalid_claims';

export type VerifyEdgeJwtResult =
  | {
      valid: true;
      claims: Pass23EdgeJwtClaims;
    }
  | {
      valid: false;
      code: VerifyEdgeJwtErrorCode;
      message: string;
    };

export interface VerifyEdgeJwtOptions {
  expectedIssuer: string;
  expectedAudience: string;
  clockToleranceSeconds?: number;
  /** When true, rejects classical Ed25519/EdDSA/ES256 tokens and requires ML-DSA-87 / ML-DSA-65. */
  requirePqc?: boolean;
  /** Optional expected `token_use` claim (e.g. `'session'`, `'callback'`, `'sdk_action'`). */
  expectedTokenUse?: 'session' | 'callback' | 'sdk_action';
  /** When explicitly false, rejects `break_glass_unverified` tokens. */
  allowBreakGlassUnverified?: boolean;
}

function validateClaims(
  payload: Record<string, unknown>,
  options: VerifyEdgeJwtOptions,
): VerifyEdgeJwtResult {
  const normalizedAudience = normalizeHostname(options.expectedAudience);
  const nowSec = Math.floor(Date.now() / 1000);
  const tolerance = options.clockToleranceSeconds ?? 5;

  if (typeof payload.exp !== 'number') {
    return { valid: false, code: 'invalid_claims', message: 'JWT missing numeric exp claim' };
  }
  if (payload.exp + tolerance < nowSec) {
    return { valid: false, code: 'expired', message: 'JWT has expired' };
  }
  if (typeof payload.nbf === 'number' && payload.nbf - tolerance > nowSec) {
    return { valid: false, code: 'invalid_claims', message: 'JWT not yet valid (nbf)' };
  }
  if (typeof payload.iat === 'number' && payload.iat - Math.max(tolerance, 30) > nowSec) {
    return { valid: false, code: 'invalid_claims', message: 'JWT issued-at (iat) is in the future' };
  }

  if (payload.iss !== options.expectedIssuer) {
    return { valid: false, code: 'invalid_issuer', message: 'JWT issuer mismatch' };
  }

  const aud = Array.isArray(payload.aud) ? payload.aud[0] : payload.aud;
  if (typeof aud !== 'string' || aud !== normalizedAudience) {
    return {
      valid: false,
      code: 'invalid_audience',
      message: 'JWT audience does not match target tenant hostname',
    };
  }

  if (
    payload.kyc_lane !== 'default_id_sms' &&
    payload.kyc_lane !== 'default_id_bank' &&
    payload.kyc_lane !== 'default_id_biometric' &&
    payload.kyc_lane !== 'lite_sms' &&
    payload.kyc_lane !== 'lite_bank' &&
    payload.kyc_lane !== 'strong_id_sms_bank' &&
    payload.kyc_lane !== 'domestic_fastpath' &&
    payload.kyc_lane !== 'monitor_pass' &&
    payload.kyc_lane !== 'break_glass_id' &&
    payload.kyc_lane !== 'break_glass_unverified'
  ) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: 'JWT missing valid kyc_lane claim',
    };
  }

  const isBreakGlassUnverified = payload.kyc_lane === 'break_glass_unverified';
  const isBreakGlass = isBreakGlassUnverified || payload.kyc_lane === 'break_glass_id';

  if (isBreakGlassUnverified) {
    if (options.allowBreakGlassUnverified === false) {
      return {
        valid: false,
        code: 'not_kyc_verified',
        message: 'Unverified break-glass session rejected by policy',
      };
    }
    if (payload.kyc_verified !== false) {
      return {
        valid: false,
        code: 'invalid_claims',
        message: 'break_glass_unverified JWT must carry kyc_verified === false',
      };
    }
  } else if (payload.kyc_verified !== true) {
    return {
      valid: false,
      code: 'not_kyc_verified',
      message: 'JWT does not carry kyc_verified === true',
    };
  }

  const parsedSessionMaxAge =
    typeof payload.session_max_age === 'number' &&
    Number.isInteger(payload.session_max_age) &&
    payload.session_max_age >= 60 &&
    payload.session_max_age <= 86_400
      ? payload.session_max_age
      : undefined;

  const parsedAllowedRoutes = Array.isArray(payload.allowed_routes)
    ? payload.allowed_routes
        .filter(
          (r): r is string =>
            typeof r === 'string' &&
            r.trim().length > 0 &&
            r.trim().length <= 256 &&
            r.trim().startsWith('/'),
        )
        .map((r) => r.trim())
        .slice(0, 12)
    : undefined;

  if (isBreakGlass) {
    if (parsedSessionMaxAge === undefined) {
      return {
        valid: false,
        code: 'invalid_claims',
        message: 'Break-glass JWT requires valid session_max_age (60..86400 seconds)',
      };
    }
    if (!parsedAllowedRoutes || parsedAllowedRoutes.length === 0) {
      return {
        valid: false,
        code: 'invalid_claims',
        message: 'Break-glass JWT requires non-empty allowed_routes',
      };
    }
  }

  const parsedBreakGlassCode =
    typeof payload.break_glass_code === 'string' && payload.break_glass_code.trim().length > 0
      ? payload.break_glass_code.trim().slice(0, 48)
      : undefined;

  const parsedStrength =
    payload.kyc_strength === 'lite' ||
    payload.kyc_strength === 'standard' ||
    payload.kyc_strength === 'strong'
      ? payload.kyc_strength
      : undefined;

  if (
    (payload.kyc_lane === 'lite_sms' || payload.kyc_lane === 'lite_bank') &&
    parsedStrength &&
    parsedStrength !== 'lite'
  ) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: `JWT ${payload.kyc_lane} lane cannot assert higher kyc_strength than lite`,
    };
  }

  const parsedRecordsMatchStatus =
    !isBreakGlassUnverified &&
    (payload.records_match_status === 'none' ||
      payload.records_match_status === 'no_match' ||
      payload.records_match_status === 'close_match' ||
      payload.records_match_status === 'match')
      ? payload.records_match_status
      : undefined;

  if (
    (payload.kyc_lane === 'strong_id_sms_bank' || parsedStrength === 'strong') &&
    parsedRecordsMatchStatus !== undefined &&
    parsedRecordsMatchStatus !== 'match' &&
    parsedRecordsMatchStatus !== 'close_match'
  ) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: 'Strong verification JWT requires official records match (match or close_match)',
    };
  }

  if (
    typeof payload.sub !== 'string' ||
    typeof payload.jti !== 'string' ||
    typeof payload.iat !== 'number' ||
    typeof payload.iss !== 'string'
  ) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: 'JWT missing required standard claims (sub, jti, exp, iat, iss)',
    };
  }

  const parsedTokenUse =
    payload.token_use === 'session' ||
    payload.token_use === 'callback' ||
    payload.token_use === 'sdk_action'
      ? payload.token_use
      : undefined;

  if (options.expectedTokenUse && parsedTokenUse !== options.expectedTokenUse) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: `JWT token_use "${String(parsedTokenUse ?? '')}" does not match expected "${options.expectedTokenUse}"`,
    };
  }

  const parsedScopes =
    !isBreakGlassUnverified && Array.isArray(payload.scopes)
      ? payload.scopes
          .filter(
            (s): s is string =>
              typeof s === 'string' && /^[a-z0-9:_+-]{2,48}$/i.test(s.trim()),
          )
          .map((s) => s.trim())
      : [];
  const parsedHwk = !isBreakGlassUnverified && payload.hwk === true ? true : undefined;
  const parsedEmailPolicyHash =
    !isBreakGlassUnverified &&
    typeof payload.email_policy_hash === 'string' &&
    payload.email_policy_hash.trim().length > 0 &&
    payload.email_policy_hash.trim().length <= 64
      ? payload.email_policy_hash.trim()
      : undefined;
  const parsedEmailVerified =
    !isBreakGlassUnverified && payload.email_verified === true ? true : undefined;
  const rawSessionCountry =
    typeof payload.session_country === 'string'
      ? payload.session_country.trim().toUpperCase()
      : undefined;
  const parsedSessionCountry =
    rawSessionCountry && /^(?:[A-Z]{2}|T1|XX)$/.test(rawSessionCountry)
      ? rawSessionCountry
      : undefined;
  let parsedCbStateHash: string | undefined;
  if (payload.cb_state_hash !== undefined) {
    if (typeof payload.cb_state_hash !== 'string' || !CB_STATE_HASH_RE.test(payload.cb_state_hash)) {
      return {
        valid: false,
        code: 'invalid_claims',
        message: 'JWT cb_state_hash must be a valid 43-character base64url SHA-256 digest',
      };
    }
    parsedCbStateHash = payload.cb_state_hash;
  }

  return {
    valid: true,
    claims: {
      iss: payload.iss,
      sub: payload.sub,
      aud,
      exp: payload.exp,
      iat: payload.iat,
      jti: payload.jti,
      kyc_verified: !isBreakGlassUnverified,
      kyc_lane: payload.kyc_lane,
      kyc_strength:
        parsedStrength ??
        (payload.kyc_lane === 'lite_sms' || payload.kyc_lane === 'lite_bank'
          ? 'lite'
          : payload.kyc_lane === 'strong_id_sms_bank'
            ? 'strong'
            : payload.kyc_lane === 'break_glass_id'
              ? 'standard'
              : undefined),
      ...(parsedRecordsMatchStatus ? { records_match_status: parsedRecordsMatchStatus } : {}),
      ...(parsedHwk ? { hwk: true } : {}),
      ...(parsedScopes.length > 0 ? { scopes: parsedScopes } : {}),
      ...(parsedSessionMaxAge !== undefined ? { session_max_age: parsedSessionMaxAge } : {}),
      ...(parsedAllowedRoutes && parsedAllowedRoutes.length > 0
        ? { allowed_routes: parsedAllowedRoutes }
        : {}),
      ...(parsedBreakGlassCode ? { break_glass_code: parsedBreakGlassCode } : {}),
      country: typeof payload.country === 'string' ? payload.country : 'AU',
      ...(parsedSessionCountry ? { session_country: parsedSessionCountry } : {}),
      ...(parsedEmailPolicyHash ? { email_policy_hash: parsedEmailPolicyHash } : {}),
      ...(parsedEmailVerified ? { email_verified: true } : {}),
      ...(parsedCbStateHash ? { cb_state_hash: parsedCbStateHash } : {}),
      ...(parsedTokenUse ? { token_use: parsedTokenUse } : {}),
    },
  };
}

/**
 * Statelessly verifies a 23Pass Edge JWT against a public JWKS (or pre-built LocalJwkResolver).
 * Strictly enforces algorithm allowlist (`ML-DSA-87`, `ML-DSA-65`, `Ed25519`, `EdDSA`, `ES256`),
 * cryptographic signature, `exp`, `iss`, `aud` (domain-scoped anti-replay), and `kyc_verified === true`.
 */
export async function verifyEdgeJwt(
  token: string,
  jwksOrResolver: JSONWebKeySet | LocalJwkResolver,
  options: VerifyEdgeJwtOptions,
): Promise<VerifyEdgeJwtResult> {
  if (!token) {
    return { valid: false, code: 'malformed', message: 'Empty JWT' };
  }
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { valid: false, code: 'malformed', message: 'JWT must have 3 segments' };
  }

  const [headerB64, payloadB64, sigB64] = parts;

  let protectedHeader: Record<string, unknown>;
  try {
    const parsedHeader = JSON.parse(decoder.decode(fromBase64Url(headerB64))) as unknown;
    if (!parsedHeader || typeof parsedHeader !== 'object' || Array.isArray(parsedHeader)) {
      return { valid: false, code: 'malformed', message: 'Invalid JWT protected header' };
    }
    protectedHeader = parsedHeader as Record<string, unknown>;
  } catch {
    return { valid: false, code: 'malformed', message: 'Invalid JWT protected header' };
  }

  // LOW-03 (Internal Pentest #10): Reject unsupported critical header extensions (RFC 7515 §4.1.11)
  // and unencoded payload claims (`b64: false` or non-boolean `b64`, RFC 7797).
  if (Object.prototype.hasOwnProperty.call(protectedHeader, 'crit')) {
    return {
      valid: false,
      code: 'malformed',
      message: 'Unsupported JWT critical header parameter (crit)',
    };
  }
  if (
    Object.prototype.hasOwnProperty.call(protectedHeader, 'b64') &&
    protectedHeader.b64 !== true
  ) {
    return {
      valid: false,
      code: 'malformed',
      message: 'Unsupported JWT unencoded payload header (b64)',
    };
  }

  const alg = protectedHeader.alg;
  if (!isSupportedSigningAlg(alg)) {
    return {
      valid: false,
      code: 'invalid_signature',
      message: `Unsupported JWT signing algorithm "${String(alg)}"`,
    };
  }

  // LOW-05: Prevent cross-type JWT confusion (e.g. replaying `23pass+sd-jwt`, `23pass+kyc-evidence-jwt`,
  // `at+jwt`, `kb+jwt`, or `dpop+jwt` as an Edge JWT) by requiring `typ === 'JWT'` whenever `typ` is present.
  if (
    protectedHeader.typ !== undefined &&
    (typeof protectedHeader.typ !== 'string' || protectedHeader.typ !== 'JWT')
  ) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: `Unexpected Edge JWT header typ "${String(protectedHeader.typ)}" (expected "JWT")`,
    };
  }

  const resolver = isLocalJwkResolver(jwksOrResolver)
    ? jwksOrResolver
    : createCachedLocalJwkSet(jwksOrResolver);

  if (isPqcSigningAlg(alg)) {
    const kid = typeof protectedHeader.kid === 'string' ? protectedHeader.kid : undefined;
    const candidates: CachedPqcPublicKey[] = [];

    if (kid) {
      const byKid = resolver.pqcKeysByKid.get(`${alg}:${kid}`);
      if (byKid && byKid.alg === alg) {
        candidates.push(byKid);
      }
    } else {
      for (const k of resolver.pqcKeys) {
        if (k.alg === alg) {
          candidates.push(k);
          if (candidates.length >= MAX_KEYLESS_PQC_CANDIDATES) break;
        }
      }
    }

    if (candidates.length === 0) {
      return {
        valid: false,
        code: 'invalid_signature',
        message: `No matching ${alg} public key found in JWKS`,
      };
    }

    let sigBytes: Uint8Array;
    try {
      sigBytes = fromBase64Url(sigB64);
    } catch {
      return { valid: false, code: 'malformed', message: 'Invalid base64url signature' };
    }

    const verifier = getMlDsaVerifier(alg);
    if (sigBytes.length !== verifier.lengths.signature) {
      return {
        valid: false,
        code: 'invalid_signature',
        message: `Invalid ${alg} signature length (got ${sigBytes.length}, expected ${verifier.lengths.signature})`,
      };
    }

    const signingBytes = encoder.encode(`${headerB64}.${payloadB64}`);
    let sigValid = false;
    for (const candidate of candidates) {
      if (verifier.verify(sigBytes, signingBytes, candidate.publicKey)) {
        sigValid = true;
        break;
      }
    }

    if (!sigValid) {
      return {
        valid: false,
        code: 'invalid_signature',
        message: `${alg} post-quantum signature verification failed`,
      };
    }

    let payload: Record<string, unknown>;
    try {
      const parsedPayload = JSON.parse(decoder.decode(fromBase64Url(payloadB64))) as unknown;
      if (!parsedPayload || typeof parsedPayload !== 'object' || Array.isArray(parsedPayload)) {
        return { valid: false, code: 'malformed', message: 'Invalid JWT JSON payload' };
      }
      payload = parsedPayload as Record<string, unknown>;
    } catch {
      return { valid: false, code: 'malformed', message: 'Invalid JWT JSON payload' };
    }

    return validateClaims(payload, options);
  }

  if (options.requirePqc) {
    return {
      valid: false,
      code: 'invalid_signature',
      message: `Classical algorithm "${alg}" rejected: post-quantum ML-DSA signature required`,
    };
  }

  if (!resolver.joseResolver) {
    return {
      valid: false,
      code: 'invalid_signature',
      message: `No matching classical ${alg} public key found in JWKS`,
    };
  }

  const normalizedAudience = normalizeHostname(options.expectedAudience);

  try {
    const { payload } = await jwtVerify(token, resolver.joseResolver, {
      algorithms: ['Ed25519', 'EdDSA', 'ES256'],
      issuer: options.expectedIssuer,
      audience: normalizedAudience,
      clockTolerance: options.clockToleranceSeconds ?? 5,
    });

    return validateClaims(payload as Record<string, unknown>, options);
  } catch (err) {
    if (err instanceof joseErrors.JWTExpired) {
      return { valid: false, code: 'expired', message: 'JWT has expired' };
    }
    if (err instanceof joseErrors.JWTClaimValidationFailed) {
      if (err.claim === 'aud') {
        return { valid: false, code: 'invalid_audience', message: err.message };
      }
      if (err.claim === 'iss') {
        return { valid: false, code: 'invalid_issuer', message: err.message };
      }
      return { valid: false, code: 'invalid_claims', message: err.message };
    }
    if (
      err instanceof joseErrors.JWSSignatureVerificationFailed ||
      err instanceof joseErrors.JWKSNoMatchingKey
    ) {
      return { valid: false, code: 'invalid_signature', message: err.message };
    }
    return {
      valid: false,
      code: 'malformed',
      message: err instanceof Error ? err.message : 'JWT verification failed',
    };
  }
}

export function isPqcSealedSessionToken(token: string): boolean {
  return token.startsWith(PQC_SESSION_TOKEN_PREFIX);
}

const MIN_MASTER_SECRET_LENGTH = 16;

async function deriveTenantAesKey(
  masterSecret: string,
  tenantHostname: string,
): Promise<CryptoKey> {
  if (typeof masterSecret !== 'string' || masterSecret.trim().length < MIN_MASTER_SECRET_LENGTH) {
    throw new Error(
      `Master cookie secret must be at least ${MIN_MASTER_SECRET_LENGTH} characters`,
    );
  }
  const aud = normalizeHostname(tenantHostname);
  const secretBytes = encoder.encode(masterSecret);
  const fingerprintBuf = await crypto.subtle.digest('SHA-256', secretBytes);
  const cacheKey = `${aud}\0${toBase64Url(new Uint8Array(fingerprintBuf))}`;
  const cached = derivedKeyCache.get(cacheKey);
  if (cached) {
    derivedKeyCache.delete(cacheKey);
    derivedKeyCache.set(cacheKey, cached);
    return cached;
  }

  const baseKey = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    'HKDF',
    false,
    ['deriveKey'],
  );

  const aesKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: HKDF_SALT,
      info: encoder.encode(`23pass:edge-session:v2:${aud}`),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );

  if (derivedKeyCache.size >= MAX_DERIVED_KEY_CACHE) {
    const oldest = derivedKeyCache.keys().next().value;
    if (oldest !== undefined) derivedKeyCache.delete(oldest);
  }
  derivedKeyCache.set(cacheKey, aesKey);
  return aesKey;
}

function buildSessionAad(tenantHostname: string, issuer: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(
    `v2pqc:${normalizeHostname(tenantHostname)}:${issuer}`,
  ) as Uint8Array<ArrayBuffer>;
}

/**
 * Seals verified Edge JWT claims into a compact (<400-byte) quantum-resistant
 * AES-256-GCM cookie token bound to `(claims.aud, claims.iss)` via AEAD AAD.
 */
export async function sealEdgeSessionToken(
  claims: Pass23EdgeJwtClaims,
  masterSecret: string,
): Promise<string> {
  const aud = normalizeHostname(claims.aud);
  const key = await deriveTenantAesKey(masterSecret, aud);
  const iv = new Uint8Array(AES_GCM_IV_BYTES);
  crypto.getRandomValues(iv);

  const isBreakGlassUnverified = claims.kyc_lane === 'break_glass_unverified';
  const compactPayload: Record<string, unknown> = {
    iss: claims.iss,
    sub: claims.sub,
    aud,
    exp: claims.exp,
    iat: claims.iat,
    jti: claims.jti,
    kyc_verified: isBreakGlassUnverified ? false : true,
    kyc_lane: claims.kyc_lane,
    country: claims.country,
  };
  if (claims.kyc_strength) {
    compactPayload.kyc_strength = claims.kyc_strength;
  }
  if (claims.records_match_status && !isBreakGlassUnverified) {
    compactPayload.records_match_status = claims.records_match_status;
  }
  if (claims.hwk === true && !isBreakGlassUnverified) {
    compactPayload.hwk = true;
  }
  if (!isBreakGlassUnverified && Array.isArray(claims.scopes) && claims.scopes.length > 0) {
    const cleanScopes = claims.scopes
      .filter((s): s is string => typeof s === 'string' && /^[a-z0-9:_+-]{2,48}$/i.test(s.trim()))
      .map((s) => s.trim());
    if (cleanScopes.length > 0) {
      compactPayload.scopes = cleanScopes;
    }
  }
  if (
    typeof claims.session_max_age === 'number' &&
    Number.isInteger(claims.session_max_age) &&
    claims.session_max_age >= 60 &&
    claims.session_max_age <= 86_400
  ) {
    compactPayload.session_max_age = claims.session_max_age;
  }
  if (Array.isArray(claims.allowed_routes) && claims.allowed_routes.length > 0) {
    const cleanRoutes = claims.allowed_routes
      .filter((r): r is string => typeof r === 'string' && r.trim().startsWith('/'))
      .map((r) => r.trim())
      .slice(0, 12);
    if (cleanRoutes.length > 0) {
      compactPayload.allowed_routes = cleanRoutes;
    }
  }
  if (typeof claims.break_glass_code === 'string' && claims.break_glass_code.trim().length > 0) {
    compactPayload.break_glass_code = claims.break_glass_code.trim().slice(0, 48);
  }
  const rawSessionCountry =
    typeof claims.session_country === 'string'
      ? claims.session_country.trim().toUpperCase()
      : '';
  if (
    rawSessionCountry &&
    rawSessionCountry !== 'XX' &&
    /^(?:[A-Z]{2}|T1)$/.test(rawSessionCountry)
  ) {
    compactPayload.session_country = rawSessionCountry;
  }
  if (claims.session_au_vpn === true) {
    compactPayload.session_au_vpn = true;
  }
  if (typeof claims.email_policy_hash === 'string' && claims.email_policy_hash.trim().length > 0 && !isBreakGlassUnverified) {
    compactPayload.email_policy_hash = claims.email_policy_hash.trim().slice(0, 64);
  }
  if (claims.email_verified === true && !isBreakGlassUnverified) {
    compactPayload.email_verified = true;
  }

  const plaintext = encoder.encode(JSON.stringify(compactPayload));
  const aad = buildSessionAad(aud, claims.iss);

  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      plaintext,
    ),
  );

  return `${PQC_SESSION_TOKEN_PREFIX}${toBase64Url(iv)}.${toBase64Url(ciphertext)}`;
}

/**
 * Unseals and validates a compact `v2pqc.*` AES-256-GCM session cookie.
 */
export async function unsealEdgeSessionToken(
  token: string,
  masterSecret: string,
  options: VerifyEdgeJwtOptions,
): Promise<VerifyEdgeJwtResult> {
  if (!isPqcSealedSessionToken(token)) {
    return { valid: false, code: 'malformed', message: 'Not a v2pqc sealed session token' };
  }

  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1] || !parts[2]) {
    return { valid: false, code: 'malformed', message: 'Malformed v2pqc session token' };
  }

  const normalizedAudience = normalizeHostname(options.expectedAudience);

  let iv: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    iv = fromBase64Url(parts[1]);
    ciphertext = fromBase64Url(parts[2]);
  } catch {
    return { valid: false, code: 'malformed', message: 'Invalid base64url in v2pqc token' };
  }

  if (iv.length !== AES_GCM_IV_BYTES || ciphertext.length < 17) {
    return {
      valid: false,
      code: 'malformed',
      message: 'Invalid IV or ciphertext length in v2pqc token',
    };
  }

  let plaintext: ArrayBuffer;
  try {
    const key = await deriveTenantAesKey(masterSecret, normalizedAudience);
    const aad = buildSessionAad(normalizedAudience, options.expectedIssuer);
    plaintext = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: iv as Uint8Array<ArrayBuffer>,
        additionalData: aad,
      },
      key,
      ciphertext as Uint8Array<ArrayBuffer>,
    );
  } catch {
    return {
      valid: false,
      code: 'invalid_signature',
      message: 'AES-256-GCM session authentication failed (tampered or wrong tenant/issuer)',
    };
  }

  let payload: Record<string, unknown>;
  try {
    const parsedPayload = JSON.parse(decoder.decode(plaintext)) as unknown;
    if (!parsedPayload || typeof parsedPayload !== 'object' || Array.isArray(parsedPayload)) {
      return { valid: false, code: 'malformed', message: 'Invalid JSON inside v2pqc session' };
    }
    payload = parsedPayload as Record<string, unknown>;
  } catch {
    return { valid: false, code: 'malformed', message: 'Invalid JSON inside v2pqc session' };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const tolerance = options.clockToleranceSeconds ?? 5;

  if (typeof payload.exp !== 'number' || payload.exp + tolerance < nowSec) {
    return { valid: false, code: 'expired', message: 'Sealed PQC session has expired' };
  }

  if (payload.iss !== options.expectedIssuer) {
    return { valid: false, code: 'invalid_issuer', message: 'Session issuer mismatch' };
  }

  if (payload.aud !== normalizedAudience) {
    return { valid: false, code: 'invalid_audience', message: 'Session audience mismatch' };
  }

  if (
    payload.kyc_lane !== 'default_id_sms' &&
    payload.kyc_lane !== 'default_id_bank' &&
    payload.kyc_lane !== 'default_id_biometric' &&
    payload.kyc_lane !== 'lite_sms' &&
    payload.kyc_lane !== 'lite_bank' &&
    payload.kyc_lane !== 'strong_id_sms_bank' &&
    payload.kyc_lane !== 'break_glass_id' &&
    payload.kyc_lane !== 'break_glass_unverified'
  ) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: 'Session missing valid kyc_lane',
    };
  }

  const isBreakGlassUnverified = payload.kyc_lane === 'break_glass_unverified';
  const isBreakGlass = isBreakGlassUnverified || payload.kyc_lane === 'break_glass_id';

  if (isBreakGlassUnverified) {
    if (options.allowBreakGlassUnverified === false) {
      return {
        valid: false,
        code: 'not_kyc_verified',
        message: 'Unverified break-glass session rejected by policy',
      };
    }
    if (payload.kyc_verified !== false) {
      return {
        valid: false,
        code: 'invalid_claims',
        message: 'break_glass_unverified session must carry kyc_verified === false',
      };
    }
  } else if (payload.kyc_verified !== true) {
    return {
      valid: false,
      code: 'not_kyc_verified',
      message: 'Session missing kyc_verified === true',
    };
  }

  const parsedSessionMaxAge =
    typeof payload.session_max_age === 'number' &&
    Number.isInteger(payload.session_max_age) &&
    payload.session_max_age >= 60 &&
    payload.session_max_age <= 86_400
      ? payload.session_max_age
      : undefined;

  const parsedAllowedRoutes = Array.isArray(payload.allowed_routes)
    ? payload.allowed_routes
        .filter(
          (r): r is string =>
            typeof r === 'string' &&
            r.trim().length > 0 &&
            r.trim().length <= 256 &&
            r.trim().startsWith('/'),
        )
        .map((r) => r.trim())
        .slice(0, 12)
    : undefined;

  if (isBreakGlass) {
    if (parsedSessionMaxAge === undefined || !parsedAllowedRoutes || parsedAllowedRoutes.length === 0) {
      return {
        valid: false,
        code: 'invalid_claims',
        message: 'Break-glass session missing session_max_age or allowed_routes',
      };
    }
  }

  const parsedBreakGlassCode =
    typeof payload.break_glass_code === 'string' && payload.break_glass_code.trim().length > 0
      ? payload.break_glass_code.trim().slice(0, 48)
      : undefined;

  const parsedStrength =
    payload.kyc_strength === 'lite' ||
    payload.kyc_strength === 'standard' ||
    payload.kyc_strength === 'strong'
      ? payload.kyc_strength
      : undefined;

  if (
    (payload.kyc_lane === 'lite_sms' || payload.kyc_lane === 'lite_bank') &&
    parsedStrength &&
    parsedStrength !== 'lite'
  ) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: `Session ${payload.kyc_lane} lane cannot assert higher kyc_strength than lite`,
    };
  }

  const parsedRecordsMatchStatus =
    !isBreakGlassUnverified &&
    (payload.records_match_status === 'none' ||
      payload.records_match_status === 'no_match' ||
      payload.records_match_status === 'close_match' ||
      payload.records_match_status === 'match')
      ? payload.records_match_status
      : undefined;

  if (
    (payload.kyc_lane === 'strong_id_sms_bank' || parsedStrength === 'strong') &&
    parsedRecordsMatchStatus !== undefined &&
    parsedRecordsMatchStatus !== 'match' &&
    parsedRecordsMatchStatus !== 'close_match'
  ) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: 'Strong verification session requires official records match (match or close_match)',
    };
  }

  if (
    typeof payload.sub !== 'string' ||
    typeof payload.jti !== 'string' ||
    typeof payload.iat !== 'number'
  ) {
    return { valid: false, code: 'invalid_claims', message: 'Session missing required claims' };
  }

  const parsedTokenUse =
    payload.token_use === 'session' ||
    payload.token_use === 'callback' ||
    payload.token_use === 'sdk_action'
      ? payload.token_use
      : payload.token_use === undefined
        ? 'session'
        : undefined;

  if (parsedTokenUse !== 'session') {
    return {
      valid: false,
      code: 'invalid_claims',
      message: `Session carries invalid token_use "${String(payload.token_use ?? '')}"`,
    };
  }

  if (options.expectedTokenUse && parsedTokenUse !== options.expectedTokenUse) {
    return {
      valid: false,
      code: 'invalid_claims',
      message: `Session token_use "${parsedTokenUse}" does not match expected "${options.expectedTokenUse}"`,
    };
  }

  const rawSessionCountry =
    typeof payload.session_country === 'string'
      ? payload.session_country.trim().toUpperCase()
      : undefined;
  if (rawSessionCountry === 'XX') {
    return {
      valid: false,
      code: 'invalid_claims',
      message: 'Sealed session cannot carry unknown session_country "XX"',
    };
  }
  const parsedSessionCountry =
    rawSessionCountry && /^(?:[A-Z]{2}|T1)$/.test(rawSessionCountry)
      ? rawSessionCountry
      : undefined;
  const parsedSessionAuVpn = payload.session_au_vpn === true;

  const parsedScopes =
    !isBreakGlassUnverified && Array.isArray(payload.scopes)
      ? payload.scopes
          .filter(
            (s): s is string =>
              typeof s === 'string' && /^[a-z0-9:_+-]{2,48}$/i.test(s.trim()),
          )
          .map((s) => s.trim())
      : [];
  const parsedHwk = !isBreakGlassUnverified && payload.hwk === true ? true : undefined;
  const parsedEmailPolicyHash =
    !isBreakGlassUnverified &&
    typeof payload.email_policy_hash === 'string' &&
    payload.email_policy_hash.trim().length > 0 &&
    payload.email_policy_hash.trim().length <= 64
      ? payload.email_policy_hash.trim()
      : undefined;
  const parsedEmailVerified =
    !isBreakGlassUnverified && payload.email_verified === true ? true : undefined;

  return {
    valid: true,
    claims: {
      iss: payload.iss,
      sub: payload.sub,
      aud: normalizedAudience,
      exp: payload.exp,
      iat: payload.iat,
      jti: payload.jti,
      kyc_verified: !isBreakGlassUnverified,
      kyc_lane: payload.kyc_lane,
      kyc_strength:
        parsedStrength ??
        (payload.kyc_lane === 'lite_sms' || payload.kyc_lane === 'lite_bank'
          ? 'lite'
          : payload.kyc_lane === 'strong_id_sms_bank'
            ? 'strong'
            : payload.kyc_lane === 'break_glass_id'
              ? 'standard'
              : undefined),
      ...(parsedRecordsMatchStatus ? { records_match_status: parsedRecordsMatchStatus } : {}),
      ...(parsedHwk ? { hwk: true } : {}),
      ...(parsedScopes.length > 0 ? { scopes: parsedScopes } : {}),
      ...(parsedSessionMaxAge !== undefined ? { session_max_age: parsedSessionMaxAge } : {}),
      ...(parsedAllowedRoutes && parsedAllowedRoutes.length > 0
        ? { allowed_routes: parsedAllowedRoutes }
        : {}),
      ...(parsedBreakGlassCode ? { break_glass_code: parsedBreakGlassCode } : {}),
      country: typeof payload.country === 'string' ? payload.country : 'AU',
      ...(parsedEmailPolicyHash ? { email_policy_hash: parsedEmailPolicyHash } : {}),
      ...(parsedEmailVerified ? { email_verified: true } : {}),
      ...(parsedSessionCountry ? { session_country: parsedSessionCountry } : {}),
      ...(parsedSessionAuVpn ? { session_au_vpn: true } : {}),
      token_use: 'session',
    },
  };
}

const PROBE_MAX_CLOCK_SKEW_SEC = 300;
const PROBE_NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;

const probeHmacKeyCache = new Map<string, CryptoKey>();

async function importProbeHmacKey(secretKey: string): Promise<CryptoKey> {
  const secretBytes = encoder.encode(secretKey);
  const fingerprintBuf = await crypto.subtle.digest('SHA-256', secretBytes);
  const cacheKey = toBase64Url(new Uint8Array(fingerprintBuf));
  const cached = probeHmacKeyCache.get(cacheKey);
  if (cached) {
    probeHmacKeyCache.delete(cacheKey);
    probeHmacKeyCache.set(cacheKey, cached);
    return cached;
  }
  const imported = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
  if (probeHmacKeyCache.size >= 32) {
    const oldest = probeHmacKeyCache.keys().next().value;
    if (oldest !== undefined) probeHmacKeyCache.delete(oldest);
  }
  probeHmacKeyCache.set(cacheKey, imported);
  return imported;
}

export interface CreateProbeChallengeOptions {
  nowSec?: number;
  nonce?: string;
}

export interface ProbeChallengeResult {
  header: string;
  tsSec: number;
  nonce: string;
}

export type VerifyProbeChallengeResult =
  | { valid: true; tsSec: number; nonce: string }
  | { valid: false };

export interface SignProbeResponseProofInput {
  tsSec: number;
  nonce: string;
  siteKey: string;
  mode: string;
  policyEtag: string;
}

/**
 * Generates an authenticated `X-23Pass-Probe` header (`v1.<ts>.<nonce>.<hmac>`) using `secretKey`.
 */
export async function createProbeChallenge(
  secretKey: string,
  options?: CreateProbeChallengeOptions,
): Promise<ProbeChallengeResult> {
  const tsSec = Math.floor(options?.nowSec ?? Date.now() / 1000);
  let nonce = options?.nonce;
  if (!nonce) {
    const bytes = new Uint8Array(18);
    crypto.getRandomValues(bytes);
    nonce = toBase64Url(bytes);
  }
  const key = await importProbeHmacKey(secretKey);
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(`23pass-probe:v1:req:${tsSec}:${nonce}`),
  );
  return {
    header: `v1.${tsSec}.${nonce}.${toBase64Url(new Uint8Array(sig))}`,
    tsSec,
    nonce,
  };
}

/**
 * Verifies an incoming `X-23Pass-Probe` header in constant time (via Web Crypto HMAC verify).
 * Unauthenticated or expired probes return `{ valid: false }` so middleware can silently fall through.
 */
export async function verifyProbeChallenge(
  headerValue: string | null | undefined,
  secretKey: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<VerifyProbeChallengeResult> {
  if (!headerValue || !secretKey) return { valid: false };
  const parts = headerValue.trim().split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') return { valid: false };
  const tsRaw = parts[1]!;
  const nonce = parts[2]!;
  const sigRaw = parts[3]!;
  if (!/^\d{9,12}$/.test(tsRaw) || !PROBE_NONCE_RE.test(nonce) || !/^[A-Za-z0-9_-]{32,64}$/.test(sigRaw)) {
    return { valid: false };
  }
  const tsSec = Number.parseInt(tsRaw, 10);
  if (!Number.isSafeInteger(tsSec) || Math.abs(nowSec - tsSec) > PROBE_MAX_CLOCK_SKEW_SEC) {
    return { valid: false };
  }
  let sigBytes: Uint8Array;
  try {
    sigBytes = fromBase64Url(sigRaw);
  } catch {
    return { valid: false };
  }
  if (sigBytes.byteLength !== 32) return { valid: false };
  const key = await importProbeHmacKey(secretKey);
  const ok = await crypto.subtle.verify(
    'HMAC',
    key,
    sigBytes as Uint8Array<ArrayBuffer>,
    encoder.encode(`23pass-probe:v1:req:${tsSec}:${nonce}`),
  );
  if (!ok) return { valid: false };
  return { valid: true, tsSec, nonce };
}

/**
 * Signs the middleware integration probe proof bound to `(tsSec, nonce, siteKey, mode, policyEtag)`.
 */
export async function signProbeResponseProof(
  input: SignProbeResponseProofInput,
  secretKey: string,
): Promise<string> {
  const key = await importProbeHmacKey(secretKey);
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(
      `23pass-probe:v1:res:${input.tsSec}:${input.nonce}:${input.siteKey}:${input.mode}:${input.policyEtag}`,
    ),
  );
  return toBase64Url(new Uint8Array(sig));
}

function bytesToHexLower(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

async function computeWebhookHmacHex(secret: string, signingInput: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(signingInput));
  return bytesToHexLower(new Uint8Array(sig));
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export interface VerifyPass23WebhookSignatureOptions {
  /** Maximum allowed replay / clock skew window in seconds (default 300s = 5 minutes). */
  toleranceSeconds?: number;
  /** Override current Unix timestamp in seconds (primarily for unit tests). */
  nowUnixSeconds?: number;
}

export interface VerifyPass23WebhookSignatureResult {
  valid: boolean;
  timestamp?: number;
  reason?:
    | 'missing_signature_header'
    | 'missing_webhook_secret'
    | 'malformed_signature_header'
    | 'timestamp_out_of_tolerance'
    | 'signature_mismatch';
}

/**
 * Verifies a 23Pass Verify webhook `X-23Pass-Signature` header (`t=<unix>,v1=<hmac_hex>[,v1=...]`)
 * in constant time with replay-window enforcement (Web Crypto — Node 18+, Workers, Edge).
 */
export async function verifyPass23WebhookSignature(
  rawBody: string,
  signatureHeader: string | null | undefined,
  webhookSecret: string,
  options: VerifyPass23WebhookSignatureOptions = {},
): Promise<VerifyPass23WebhookSignatureResult> {
  if (!signatureHeader || !signatureHeader.trim()) {
    return { valid: false, reason: 'missing_signature_header' };
  }
  const cleanSecret = webhookSecret.trim();
  if (!cleanSecret) {
    return { valid: false, reason: 'missing_webhook_secret' };
  }

  let timestamp: number | null = null;
  const v1Signatures: string[] = [];
  for (const part of signatureHeader.split(',')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key === 't') {
      // LOW-08 (Internal Pentest #11): Require strict 1-12 ASCII decimal digits and reject duplicate `t=` parameters.
      if (timestamp !== null || !/^\d{1,12}$/.test(val)) {
        return { valid: false, reason: 'malformed_signature_header' };
      }
      const parsed = Number.parseInt(val, 10);
      if (!Number.isSafeInteger(parsed) || parsed <= 0) {
        return { valid: false, reason: 'malformed_signature_header' };
      }
      timestamp = parsed;
    } else if (key === 'v1' && /^[0-9a-f]{64}$/i.test(val)) {
      if (v1Signatures.length < 8) {
        v1Signatures.push(val.toLowerCase());
      }
    }
  }

  if (!timestamp || v1Signatures.length === 0) {
    return { valid: false, reason: 'malformed_signature_header' };
  }

  const now = options.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = options.toleranceSeconds ?? 300;
  if (!Number.isFinite(tolerance) || tolerance < 0 || Math.abs(now - timestamp) > tolerance) {
    return { valid: false, timestamp, reason: 'timestamp_out_of_tolerance' };
  }

  const expectedHex = await computeWebhookHmacHex(cleanSecret, `${timestamp}.${rawBody}`);
  const matched = v1Signatures.some((sig) => constantTimeHexEqual(sig, expectedHex));
  if (!matched) {
    return { valid: false, timestamp, reason: 'signature_mismatch' };
  }
  return { valid: true, timestamp };
}
