import { createLocalJWKSet, jwtVerify } from 'jose';
import { PASS23_DEFAULT_AUTH_ORIGIN } from './constants.js';
import { toBase64Url, type JSONWebKeySet } from './crypto.js';
import { isCloudflareWorkersRuntime } from './geo-ip.js';
import { normalizeKycStrength, satisfiesIdentityStrength } from './route-matcher.js';
import { validateOutboundOrigin, type KycStrength, type RecordsMatchStatus } from './types.js';

export type Pass23SocialProvider = 'google' | 'microsoft' | 'github';

const ALLOWED_SOCIAL_PROVIDERS = new Set<Pass23SocialProvider>(['google', 'microsoft', 'github']);

/**
 * Invokes `globalThis.fetch` without receiver binding so Cloudflare Workers (`workerd`)
 * never throws `TypeError: Illegal invocation`.
 */
const defaultFetch: typeof fetch = (input, init) => globalThis.fetch(input, init);

function normalizeSocialProvider(raw: unknown): Pass23SocialProvider | undefined {
  if (typeof raw !== 'string') return undefined;
  const cleaned = raw.trim().toLowerCase();
  return ALLOWED_SOCIAL_PROVIDERS.has(cleaned as Pass23SocialProvider)
    ? (cleaned as Pass23SocialProvider)
    : undefined;
}

function resolveSocialProviderClaim(payload: Record<string, unknown>): Pass23SocialProvider | undefined {
  const direct = normalizeSocialProvider(payload.social_provider);
  if (direct) return direct;
  const lane = typeof payload.kyc_lane === 'string' ? payload.kyc_lane.trim().toLowerCase() : '';
  if (lane.startsWith('social_')) {
    const fromLane = normalizeSocialProvider(lane.slice('social_'.length));
    if (fromLane) return fromLane;
  }
  const acr = typeof payload.acr === 'string' ? payload.acr.trim().toLowerCase() : '';
  if (acr.startsWith('urn:23pass:social:')) {
    const fromAcr = normalizeSocialProvider(acr.slice('urn:23pass:social:'.length));
    if (fromAcr) return fromAcr;
  }
  return undefined;
}

export interface Pass23PkcePair {
  /** High-entropy PKCE verifier — store in an httpOnly cookie/session and submit to `/oidc/token`. */
  codeVerifier: string;
  /** Base64url-encoded SHA-256 challenge (`S256`) sent to `/oidc/authorize`. */
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

export interface BuildPass23LoginUrlOptions {
  /** 23Pass Login / OIDC Client ID (`p23oidc_...`) from `app.23pass.com.au/admin/login`. */
  clientId: string;
  /** Registered callback URL (must match Allowed Redirect URIs exactly). */
  redirectUri: string;
  /** PKCE S256 `code_challenge` generated via `generatePass23PkcePair()`. */
  codeChallenge: string;
  /** Anti-CSRF state parameter verified on callback. */
  state: string;
  /** Optional OIDC nonce verified inside the signed `id_token`. */
  nonce?: string;
  /** OIDC scopes (defaults to `'openid profile pass23:assurance'`). */
  scope?: string;
  /** Optional minimum assurance floor (`'lite' | 'standard' | 'strong'`), sent as `acr_values`. */
  minStrength?: KycStrength;
  /** Optional physical FIDO2 USB/NFC security key (AAL3 / 4FA) requirement, encoded into `acr_values`. */
  requireHardwareKey?: boolean;
  /** Optional OIDC `prompt` parameter (e.g. `'login'`, `'select_account'`, `'consent'`, `'none'`). */
  prompt?: string;
  /** Optional 1-click social login provider hint (`'google' | 'microsoft' | 'github'`). */
  socialProvider?: Pass23SocialProvider;
  /** Optional Connected Customer Org ID, `external_org_id`, or slug for brokered Enterprise SSO. */
  organization?: string;
  /** Optional email hint for Home Realm Discovery (auto-routes matching verified corporate domains to Enterprise SSO). */
  loginHint?: string;
  /** Optional override for the 23Pass issuer origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
}

export interface CreatePass23LoginRequestOptions {
  clientId: string;
  redirectUri: string;
  scope?: string;
  minStrength?: KycStrength;
  requireHardwareKey?: boolean;
  prompt?: string;
  socialProvider?: Pass23SocialProvider;
  organization?: string;
  loginHint?: string;
  state?: string;
  nonce?: string;
  authOrigin?: string;
}

export interface Pass23LoginRequest extends Pass23PkcePair {
  authorizeUrl: string;
  issuer: string;
  state: string;
  nonce: string;
}

export interface Pass23LoginClaims {
  /** Privacy-preserving pairwise user identifier scoped to your 23Pass organization. */
  sub: string;
  /** Canonical issuer origin (e.g. `https://auth.23pass.com`). */
  iss: string;
  /** Registered 23Pass Login OIDC Client ID. */
  aud: string;
  exp: number;
  iat: number;
  auth_time?: number;
  nonce?: string;
  acr?: string;
  amr: string[];
  kyc_verified: boolean;
  kyc_strength: KycStrength | 'none';
  records_match_status?: RecordsMatchStatus;
  /** True strictly when authenticated with a verified non-exportable FIDO2 physical security key (AAL3). */
  hardware_key_verified?: boolean;
  kyc_lane: string;
  country?: string;
  verified_factors: string[];
  /** Additive verified email address (present only when `email` scope was requested and consented). */
  email?: string;
  /** True when `email` was verified by 23Pass via OTP or by a brokered Enterprise SSO IdP. */
  email_verified?: boolean;
  /** Display name asserted by a brokered Enterprise SSO IdP. */
  name?: string;
  /** True when authenticated via a brokered Enterprise SSO Connected Customer Org IdP. */
  sso_authenticated?: boolean;
  /** Upstream social login provider when authenticated via 23Pass Social Login (`'google' | 'microsoft' | 'github'`). */
  social_provider?: Pass23SocialProvider;
  /** Connected Customer Org ID (`corg_...`) when brokered via Enterprise SSO. */
  org_id?: string;
  /** Downstream platform's own workspace/org ID mapped onto the Connected Customer Org. */
  external_org_id?: string | null;
  /** Verified customer organization display name. */
  org_name?: string;
  /** Live 23Pass KYB verification tier of the customer organization. */
  org_verification_tier?: 'standard' | 'kyb_verified' | 'regulated_enterprise';
  /** Upstream corporate IdP provider identifier (e.g. `'entra'`, `'okta'`, `'google_workspace'`). */
  idp_provider?: string;
  /** Upstream corporate IdP protocol (`'oidc'` | `'saml'`). */
  idp_protocol?: 'oidc' | 'saml';
  /** Raw corporate IdP + SCIM groups. */
  groups?: string[];
  /** Mapped workspace roles from the customer organization's group-to-role map. */
  roles?: string[];
}

export interface Pass23LoginUserInfo {
  sub: string;
  kyc_verified: boolean;
  kyc_strength: KycStrength | 'none';
  records_match_status?: RecordsMatchStatus;
  hardware_key_verified?: boolean;
  kyc_lane: string;
  country?: string;
  verified_factors: string[];
  email?: string;
  email_verified?: boolean;
  name?: string;
  sso_authenticated?: boolean;
  social_provider?: Pass23SocialProvider;
  org_id?: string;
  external_org_id?: string | null;
  org_name?: string;
  org_verification_tier?: 'standard' | 'kyb_verified' | 'regulated_enterprise';
  idp_provider?: string;
  idp_protocol?: 'oidc' | 'saml';
  groups?: string[];
  roles?: string[];
  acr?: string;
  amr: string[];
}

export interface VerifyPass23LoginIdTokenOptions {
  /** Expected `aud` (your 23Pass Login Client ID, `p23oidc_...`). */
  clientId: string;
  /** Expected OIDC issuer origin (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
  /** Optional expected OIDC `nonce` to prevent replay attacks. */
  expectedNonce?: string;
  /** Optional minimum assurance tier (`'lite' | 'standard' | 'strong'`). */
  minStrength?: KycStrength;
  /** When true, requires `hardware_key_verified === true` in the signed `id_token` (FIDO2 / AAL3 / 4FA). */
  requireHardwareKey?: boolean;
  /** When true, accepts brokered Enterprise SSO `idp_only` tokens where `sso_authenticated === true` and `kyc_verified === false`. */
  allowIdpOnlySso?: boolean;
  /**
   * When true, accepts 23Pass social-only OIDC login tokens (`social_provider` in `'google' | 'microsoft' | 'github'`
   * with `email_verified !== false` and `kyc_verified === false`). Never weakens `minStrength` or `requireHardwareKey`
   * when those step-up requirements are set.
   */
  allowSocialLogin?: boolean;
  /** Optional pre-fetched RS256 OIDC JWKS (skips network fetch to `/.well-known/oidc-jwks.json`). */
  jwks?: JSONWebKeySet;
  /** Optional custom fetch implementation (for tests or proxies). */
  fetchImpl?: typeof fetch;
  /** Timeout in milliseconds for JWKS fetch (default 5000 ms). */
  timeoutMs?: number;
  /** Optional current timestamp override (for tests). */
  currentDate?: Date;
}

export interface ExchangePass23LoginCodeOptions {
  /** 23Pass Login Client ID (`p23oidc_...`). */
  clientId: string;
  /** Optional confidential Client Secret (`PASS23_CLIENT_SECRET`); omit for public PKCE clients. */
  clientSecret?: string;
  /** Single-use authorization `code` returned to your callback URL. */
  code: string;
  /** Exact registered `redirect_uri` used when starting the authorization flow. */
  redirectUri: string;
  /** PKCE `code_verifier` matching the `code_challenge` sent to `/oidc/authorize`. */
  codeVerifier: string;
  /** Optional expected OIDC `nonce` verified against the signed `id_token`. */
  expectedNonce?: string;
  /** Optional minimum assurance tier enforced against the verified `id_token`. */
  minStrength?: KycStrength;
  /** When true, requires `hardware_key_verified === true` in the signed `id_token` (FIDO2 / AAL3 / 4FA). */
  requireHardwareKey?: boolean;
  /** When true, accepts brokered Enterprise SSO `idp_only` tokens where `sso_authenticated === true` and `kyc_verified === false`. */
  allowIdpOnlySso?: boolean;
  /**
   * When true, accepts 23Pass social-only OIDC login tokens (`social_provider` in `'google' | 'microsoft' | 'github'`
   * with `email_verified !== false` and `kyc_verified === false`). Never weakens `minStrength` or `requireHardwareKey`.
   */
  allowSocialLogin?: boolean;
  /** Optional issuer origin override (defaults to `https://auth.23pass.com`). */
  authOrigin?: string;
  /** Optional pre-fetched RS256 OIDC JWKS (skips network fetch). */
  jwks?: JSONWebKeySet;
  /** Optional custom fetch implementation. */
  fetchImpl?: typeof fetch;
  /** Request timeout in milliseconds (default 8000 ms). */
  timeoutMs?: number;
  /** Optional current timestamp override (for tests). */
  currentDate?: Date;
}

export interface Pass23LoginTokenResult {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  idToken: string;
  scope: string;
  claims: Pass23LoginClaims;
}

export interface FetchPass23LoginUserInfoOptions {
  accessToken: string;
  authOrigin?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

const OIDC_JWKS_CACHE_TTL_MS = 5 * 60_000;
const OIDC_JWKS_FORCE_REFRESH_COOLDOWN_MS = 60_000;
const OIDC_JWKS_MAX_ISSUERS = 32;
const oidcJwksCache = new Map<
  string,
  {
    jwks: JSONWebKeySet;
    resolver: ReturnType<typeof createLocalJWKSet>;
    fetchedAt: number;
    lastForcedRefreshAt: number;
  }
>();
const oidcJwksInflight = new Map<string, Promise<ReturnType<typeof createLocalJWKSet>>>();

function normalizeIssuer(raw?: string): string {
  return validateOutboundOrigin(raw || PASS23_DEFAULT_AUTH_ORIGIN, '23Pass Login authOrigin');
}

function randomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

function encodeBasicAuth(clientId: string, clientSecret: string): string {
  const raw = `${clientId}:${clientSecret}`;
  const bytes = new TextEncoder().encode(raw);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return `Basic ${btoa(binary)}`;
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchImpl: typeof fetch,
): Promise<Response> {
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    return await fetchImpl(url, {
      redirect: 'manual',
      ...init,
      ...(controller ? { signal: controller.signal } : {}),
    });
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function getOidcJwksResolver(
  issuer: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  forceRefresh = false,
): Promise<ReturnType<typeof createLocalJWKSet>> {
  const now = Date.now();
  const cached = oidcJwksCache.get(issuer);
  if (!forceRefresh && cached && now - cached.fetchedAt < OIDC_JWKS_CACHE_TTL_MS) {
    oidcJwksCache.delete(issuer);
    oidcJwksCache.set(issuer, cached);
    return cached.resolver;
  }
  // Allow immediate first refresh on real key rotation, then enforce 60s anti-storm cooldown
  if (
    forceRefresh &&
    cached &&
    cached.lastForcedRefreshAt > 0 &&
    now - cached.lastForcedRefreshAt < OIDC_JWKS_FORCE_REFRESH_COOLDOWN_MS
  ) {
    return cached.resolver;
  }

  const runFetch = async (): Promise<ReturnType<typeof createLocalJWKSet>> => {
    const jwksUrl = `${issuer}/.well-known/oidc-jwks.json`;
    const res = await fetchWithTimeout(
      jwksUrl,
      { method: 'GET', headers: { Accept: 'application/json' } },
      timeoutMs,
      fetchImpl,
    );
    if (!res.ok) {
      throw new Error(`Failed to fetch 23Pass OIDC JWKS from ${jwksUrl} (HTTP ${res.status})`);
    }
    const jwks = (await res.json()) as JSONWebKeySet;
    if (!jwks || !Array.isArray(jwks.keys)) {
      throw new Error('23Pass OIDC JWKS response is malformed');
    }
    const resolver = createLocalJWKSet(jwks);
    if (!oidcJwksCache.has(issuer) && oidcJwksCache.size >= OIDC_JWKS_MAX_ISSUERS) {
      const oldest = oidcJwksCache.keys().next().value;
      if (oldest !== undefined) oidcJwksCache.delete(oldest);
    }
    const doneAt = Date.now();
    oidcJwksCache.delete(issuer);
    oidcJwksCache.set(issuer, {
      jwks,
      resolver,
      fetchedAt: doneAt,
      lastForcedRefreshAt: forceRefresh ? doneAt : (cached?.lastForcedRefreshAt ?? 0),
    });
    return resolver;
  };

  if (isCloudflareWorkersRuntime()) {
    return runFetch();
  }

  const inflightKey = `${issuer}:${forceRefresh ? 'force' : 'normal'}`;
  const existing = oidcJwksInflight.get(inflightKey);
  if (existing) return existing;

  const pending = runFetch().finally(() => {
    oidcJwksInflight.delete(inflightKey);
  });
  oidcJwksInflight.set(inflightKey, pending);
  return pending;
}

/** Clears the in-memory OIDC RS256 JWKS cache (useful in tests). */
export function clearPass23LoginJwksCache(): void {
  oidcJwksCache.clear();
  oidcJwksInflight.clear();
}

/**
 * Generates an RFC 7636 PKCE `S256` verifier/challenge pair using Web Crypto.
 */
export async function generatePass23PkcePair(): Promise<Pass23PkcePair> {
  const codeVerifier = randomBase64Url(32);
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(codeVerifier),
  );
  const codeChallenge = toBase64Url(new Uint8Array(digest));
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
  };
}

/**
 * Builds a 23Pass Login (`"Continue with 23Pass"`) OIDC authorization URL with PKCE `S256`.
 */
export function buildPass23LoginUrl(options: BuildPass23LoginUrlOptions): string {
  const clientId = options.clientId.trim();
  const redirectUri = options.redirectUri.trim();
  const codeChallenge = options.codeChallenge.trim();
  const state = options.state.trim();
  if (!clientId) throw new Error('23Pass Login requires a non-empty clientId');
  if (!redirectUri) throw new Error('23Pass Login requires a non-empty redirectUri');
  if (!codeChallenge) throw new Error('23Pass Login requires a non-empty PKCE S256 codeChallenge');
  if (!state) throw new Error('23Pass Login requires a non-empty CSRF state');

  const issuer = normalizeIssuer(options.authOrigin);
  const url = new URL(`${issuer}/oidc/authorize`);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  const rawScope = (options.scope ?? 'openid profile pass23:assurance').trim() || 'openid';
  const scopeTokens = rawScope.split(/\s+/).filter(Boolean);
  if (!scopeTokens.includes('openid')) {
    scopeTokens.unshift('openid');
  }
  url.searchParams.set('scope', scopeTokens.join(' '));
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  url.searchParams.set('state', state);
  if (options.nonce?.trim()) {
    url.searchParams.set('nonce', options.nonce.trim());
  }
  if (options.minStrength) {
    url.searchParams.set(
      'acr_values',
      options.requireHardwareKey
        ? `urn:23pass:strength:${options.minStrength}:hwk`
        : `urn:23pass:strength:${options.minStrength}`,
    );
  } else if (options.requireHardwareKey) {
    url.searchParams.set('acr_values', 'urn:23pass:aal:3');
  }
  if (options.prompt?.trim()) {
    url.searchParams.set('prompt', options.prompt.trim());
  }
  if (options.socialProvider !== undefined) {
    const normalizedProvider = normalizeSocialProvider(options.socialProvider);
    if (!normalizedProvider) {
      throw new Error(
        `23Pass Login socialProvider must be one of "google", "microsoft", or "github" (got "${String(options.socialProvider)}")`,
      );
    }
    url.searchParams.set('social_provider', normalizedProvider);
  }
  if (options.organization?.trim()) {
    url.searchParams.set('organization', options.organization.trim());
  }
  if (options.loginHint?.trim()) {
    url.searchParams.set('login_hint', options.loginHint.trim());
  }
  return url.toString();
}

/**
 * Generates PKCE `S256`, CSRF `state`, OIDC `nonce`, and a ready-to-redirect
 * 23Pass Login authorization URL in one call.
 */
export async function createPass23LoginRequest(
  options: CreatePass23LoginRequestOptions,
): Promise<Pass23LoginRequest> {
  const issuer = normalizeIssuer(options.authOrigin);
  const pkce = await generatePass23PkcePair();
  const state = options.state?.trim() || randomBase64Url(24);
  const nonce = options.nonce?.trim() || randomBase64Url(24);
  const authorizeUrl = buildPass23LoginUrl({
    clientId: options.clientId,
    redirectUri: options.redirectUri,
    codeChallenge: pkce.codeChallenge,
    state,
    nonce,
    scope: options.scope,
    minStrength: options.minStrength,
    requireHardwareKey: options.requireHardwareKey,
    prompt: options.prompt,
    socialProvider: options.socialProvider,
    organization: options.organization,
    loginHint: options.loginHint,
    authOrigin: issuer,
  });
  return {
    ...pkce,
    authorizeUrl,
    issuer,
    state,
    nonce,
  };
}

/**
 * Cryptographically verifies a 23Pass Login RS256 `id_token` against
 * `/.well-known/oidc-jwks.json` and enforces issuer, audience, nonce, and minimum assurance strength.
 */
export async function verifyPass23LoginIdToken(
  idToken: string,
  options: VerifyPass23LoginIdTokenOptions,
): Promise<Pass23LoginClaims> {
  const token = idToken.trim();
  const clientId = options.clientId.trim();
  if (!token) throw new Error('23Pass Login id_token is required');
  if (!clientId) throw new Error('23Pass Login clientId is required');

  const issuer = normalizeIssuer(options.authOrigin);
  const fetchImpl = options.fetchImpl ?? defaultFetch;
  const timeoutMs = options.timeoutMs ?? 5000;

  const verifyWithResolver = async (resolver: ReturnType<typeof createLocalJWKSet>) =>
    jwtVerify(token, resolver, {
      algorithms: ['RS256'],
      issuer,
      audience: clientId,
      clockTolerance: 30,
      requiredClaims: ['exp', 'iat', 'sub'],
      ...(options.currentDate ? { currentDate: options.currentDate } : {}),
    });

  let verified;
  if (options.jwks) {
    verified = await verifyWithResolver(createLocalJWKSet(options.jwks));
  } else {
    const resolver = await getOidcJwksResolver(issuer, fetchImpl, timeoutMs, false);
    try {
      verified = await verifyWithResolver(resolver);
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === 'ERR_JWKS_NO_MATCHING_KEY') {
        const freshResolver = await getOidcJwksResolver(issuer, fetchImpl, timeoutMs, true);
        verified = await verifyWithResolver(freshResolver);
      } else {
        throw err;
      }
    }
  }

  // LOW-12: Reject unexpected non-JWT `typ` headers (e.g. `at+jwt`, `23pass+sd-jwt`) to prevent JWT type confusion.
  const headerTyp = verified.protectedHeader.typ;
  if (headerTyp !== undefined && (typeof headerTyp !== 'string' || headerTyp.toUpperCase() !== 'JWT')) {
    throw new Error(`Unexpected 23Pass Login id_token typ "${String(headerTyp)}" (expected "JWT")`);
  }

  const payload = verified.payload as Record<string, unknown>;
  const nowSec = Math.floor((options.currentDate ? options.currentDate.getTime() : Date.now()) / 1000);
  if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat) || payload.iat <= 0) {
    throw new Error('23Pass Login id_token is missing a valid positive iat claim');
  }
  if (payload.iat > nowSec + 30) {
    throw new Error('23Pass Login id_token iat is in the future');
  }
  // OIDC Core §3.1.3.7: validate azp when multiple audiences are present (or whenever azp is present)
  if (Array.isArray(payload.aud) && payload.aud.length > 1) {
    if (typeof payload.azp !== 'string' || payload.azp !== clientId) {
      throw new Error('23Pass Login id_token azp claim must match clientId when multiple audiences are present');
    }
  } else if (payload.azp !== undefined && payload.azp !== clientId) {
    throw new Error('23Pass Login id_token azp claim does not match clientId');
  }
  const sub = typeof payload.sub === 'string' ? payload.sub.trim() : '';
  if (!sub) {
    throw new Error('23Pass Login id_token is missing a valid sub claim');
  }
  if (options.expectedNonce !== undefined) {
    const actualNonce = typeof payload.nonce === 'string' ? payload.nonce : '';
    const expectedNonce = options.expectedNonce;
    let diff = actualNonce.length ^ expectedNonce.length;
    const len = Math.min(actualNonce.length, expectedNonce.length);
    for (let i = 0; i < len; i++) {
      diff |= actualNonce.charCodeAt(i) ^ expectedNonce.charCodeAt(i);
    }
    if (!actualNonce || diff !== 0) {
      throw new Error('23Pass Login id_token nonce mismatch');
    }
  }
  const socialProvider = resolveSocialProviderClaim(payload);
  const isIdpOnlySso = options.allowIdpOnlySso === true && payload.sso_authenticated === true;
  const isSocialOnlyCandidate = options.allowSocialLogin === true && Boolean(socialProvider);
  if (payload.kyc_verified !== true && !isIdpOnlySso) {
    if (!isSocialOnlyCandidate) {
      throw new Error('23Pass Login id_token is not kyc_verified');
    }
    if (payload.email_verified === false) {
      throw new Error('23Pass Login social id_token requires a verified email address');
    }
  }

  const kycVerified = payload.kyc_verified === true;
  const kycStrength: KycStrength | 'none' = !kycVerified
    ? 'none'
    : normalizeKycStrength(
        typeof payload.kyc_strength === 'string' ? payload.kyc_strength : undefined,
        'lite',
      );
  // MED-13 (Internal Pentest #11): Enforce `minStrength` unconditionally whenever specified so
  // combining `allowIdpOnlySso: true` with `minStrength` never accepts unverified IdP-only SSO
  // while rejecting higher-assurance Lite/Standard KYC+SSO tokens.
  if (
    options.minStrength &&
    (!kycVerified || kycStrength === 'none' || !satisfiesIdentityStrength(kycStrength, options.minStrength))
  ) {
    throw new Error(
      `23Pass Login assurance strength "${kycStrength}" does not meet required "${options.minStrength}"`,
    );
  }

  const hardwareKeyVerified = payload.hardware_key_verified === true;
  if (options.requireHardwareKey && !hardwareKeyVerified) {
    throw new Error(
      '23Pass Login requires a verified physical FIDO2 security key (hardware_key_verified)',
    );
  }

  const parsedRecordsMatchStatus: RecordsMatchStatus | undefined =
    payload.records_match_status === 'none' ||
    payload.records_match_status === 'no_match' ||
    payload.records_match_status === 'close_match' ||
    payload.records_match_status === 'match'
      ? payload.records_match_status
      : undefined;

  const parsedEmail =
    typeof payload.email === 'string' && payload.email.trim() ? payload.email.trim() : undefined;
  const parsedEmailVerified =
    typeof payload.email_verified === 'boolean' ? payload.email_verified : undefined;
  const parsedOrgTier =
    payload.org_verification_tier === 'standard' ||
    payload.org_verification_tier === 'kyb_verified' ||
    payload.org_verification_tier === 'regulated_enterprise'
      ? payload.org_verification_tier
      : undefined;
  const parsedIdpProtocol =
    payload.idp_protocol === 'oidc' || payload.idp_protocol === 'saml'
      ? payload.idp_protocol
      : undefined;

  const aud = Array.isArray(payload.aud) ? String(payload.aud[0] ?? clientId) : String(payload.aud ?? clientId);
  return {
    sub,
    iss: typeof payload.iss === 'string' ? payload.iss : issuer,
    aud,
    exp: typeof payload.exp === 'number' ? payload.exp : 0,
    iat: typeof payload.iat === 'number' ? payload.iat : 0,
    ...(typeof payload.auth_time === 'number' ? { auth_time: payload.auth_time } : {}),
    ...(typeof payload.nonce === 'string' ? { nonce: payload.nonce } : {}),
    ...(typeof payload.acr === 'string' ? { acr: payload.acr } : {}),
    amr: Array.isArray(payload.amr) ? payload.amr.filter((x): x is string => typeof x === 'string') : [],
    kyc_verified: payload.kyc_verified === true,
    kyc_strength: kycStrength,
    ...(parsedRecordsMatchStatus ? { records_match_status: parsedRecordsMatchStatus } : {}),
    ...(typeof payload.hardware_key_verified === 'boolean'
      ? { hardware_key_verified: hardwareKeyVerified }
      : {}),
    kyc_lane:
      typeof payload.kyc_lane === 'string' && payload.kyc_lane.trim()
        ? payload.kyc_lane.trim()
        : kycVerified
          ? 'default_id_sms'
          : 'none',
    ...(typeof payload.country === 'string' && payload.country.trim()
      ? { country: payload.country.trim() }
      : kycVerified
        ? { country: 'AU' }
        : {}),
    verified_factors: Array.isArray(payload.verified_factors)
      ? payload.verified_factors.filter((x): x is string => typeof x === 'string')
      : [],
    ...(parsedEmail ? { email: parsedEmail } : {}),
    ...(parsedEmailVerified !== undefined ? { email_verified: parsedEmailVerified } : {}),
    ...(typeof payload.name === 'string' && payload.name.trim() ? { name: payload.name.trim() } : {}),
    ...(payload.sso_authenticated === true ? { sso_authenticated: true } : {}),
    ...(socialProvider ? { social_provider: socialProvider } : {}),
    ...(typeof payload.org_id === 'string' ? { org_id: payload.org_id } : {}),
    ...(payload.external_org_id === null || typeof payload.external_org_id === 'string'
      ? { external_org_id: payload.external_org_id }
      : {}),
    ...(typeof payload.org_name === 'string' ? { org_name: payload.org_name } : {}),
    ...(parsedOrgTier ? { org_verification_tier: parsedOrgTier } : {}),
    ...(typeof payload.idp_provider === 'string' ? { idp_provider: payload.idp_provider } : {}),
    ...(parsedIdpProtocol ? { idp_protocol: parsedIdpProtocol } : {}),
    ...(Array.isArray(payload.groups)
      ? { groups: payload.groups.filter((x): x is string => typeof x === 'string') }
      : {}),
    ...(Array.isArray(payload.roles)
      ? { roles: payload.roles.filter((x): x is string => typeof x === 'string') }
      : {}),
  };
}

/**
 * Exchanges a single-use 23Pass Login authorization code + PKCE `code_verifier` at
 * `POST /oidc/token` and cryptographically verifies the returned `RS256` `id_token`.
 */
export async function exchangePass23LoginCode(
  options: ExchangePass23LoginCodeOptions,
): Promise<Pass23LoginTokenResult> {
  const clientId = options.clientId.trim();
  const code = options.code.trim();
  const redirectUri = options.redirectUri.trim();
  const codeVerifier = options.codeVerifier.trim();
  if (!clientId) throw new Error('23Pass Login requires a non-empty clientId');
  if (!code) throw new Error('23Pass Login requires a non-empty authorization code');
  if (!redirectUri) throw new Error('23Pass Login requires a non-empty redirectUri');
  if (!codeVerifier) throw new Error('23Pass Login requires a non-empty PKCE codeVerifier');

  const issuer = normalizeIssuer(options.authOrigin);
  const fetchImpl = options.fetchImpl ?? defaultFetch;
  const timeoutMs = options.timeoutMs ?? 8000;

  const body = new URLSearchParams();
  body.set('grant_type', 'authorization_code');
  body.set('code', code);
  body.set('redirect_uri', redirectUri);
  body.set('code_verifier', codeVerifier);
  body.set('client_id', clientId);

  const headers: Record<string, string> = {
    'Content-Type': 'application/x-www-form-urlencoded',
    Accept: 'application/json',
  };
  if (options.clientSecret?.trim()) {
    headers.Authorization = encodeBasicAuth(clientId, options.clientSecret.trim());
  }

  const res = await fetchWithTimeout(
    `${issuer}/oidc/token`,
    {
      method: 'POST',
      headers,
      body: body.toString(),
      redirect: 'manual',
    },
    timeoutMs,
    fetchImpl,
  );
  const json = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (!res.ok) {
    const errCode = typeof json?.error === 'string' ? json.error : `http_${res.status}`;
    const errDesc =
      typeof json?.error_description === 'string' ? json.error_description : `HTTP ${res.status}`;
    throw new Error(`23Pass Login token exchange failed (${errCode}): ${errDesc}`);
  }

  const accessToken = typeof json?.access_token === 'string' ? json.access_token : '';
  const idToken = typeof json?.id_token === 'string' ? json.id_token : '';
  if (!accessToken || !idToken) {
    throw new Error('23Pass Login token response is missing access_token or id_token');
  }

  const claims = await verifyPass23LoginIdToken(idToken, {
    clientId,
    authOrigin: issuer,
    expectedNonce: options.expectedNonce,
    minStrength: options.minStrength,
    requireHardwareKey: options.requireHardwareKey,
    allowIdpOnlySso: options.allowIdpOnlySso,
    allowSocialLogin: options.allowSocialLogin,
    jwks: options.jwks,
    fetchImpl,
    timeoutMs,
    currentDate: options.currentDate,
  });

  return {
    accessToken,
    tokenType: typeof json?.token_type === 'string' ? json.token_type : 'Bearer',
    expiresIn: typeof json?.expires_in === 'number' ? json.expires_in : 3600,
    idToken,
    scope: typeof json?.scope === 'string' ? json.scope : 'openid',
    claims,
  };
}

/**
 * Fetches verified user claims from `GET /oidc/userinfo` using a 23Pass Login Bearer access token.
 */
export async function fetchPass23LoginUserInfo(
  options: FetchPass23LoginUserInfoOptions,
): Promise<Pass23LoginUserInfo> {
  const accessToken = options.accessToken.trim();
  if (!accessToken) throw new Error('23Pass Login accessToken is required');

  const issuer = normalizeIssuer(options.authOrigin);
  const fetchImpl = options.fetchImpl ?? defaultFetch;
  const timeoutMs = options.timeoutMs ?? 5000;

  const res = await fetchWithTimeout(
    `${issuer}/oidc/userinfo`,
    {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/json',
      },
    },
    timeoutMs,
    fetchImpl,
  );
  const json = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (!res.ok || !json || typeof json.sub !== 'string') {
    const errDesc =
      typeof json?.error_description === 'string' ? json.error_description : `HTTP ${res.status}`;
    throw new Error(`23Pass Login userinfo request failed: ${errDesc}`);
  }

  const parsedUserInfoRecordsMatchStatus: RecordsMatchStatus | undefined =
    json.records_match_status === 'none' ||
    json.records_match_status === 'no_match' ||
    json.records_match_status === 'close_match' ||
    json.records_match_status === 'match'
      ? json.records_match_status
      : undefined;

  const parsedUserInfoEmail =
    typeof json.email === 'string' && json.email.trim() ? json.email.trim() : undefined;
  const parsedUserInfoEmailVerified =
    typeof json.email_verified === 'boolean' ? json.email_verified : undefined;

  const kycVerified = json.kyc_verified === true;
  const kycStrength: KycStrength | 'none' = !kycVerified
    ? 'none'
    : normalizeKycStrength(
        typeof json.kyc_strength === 'string' ? json.kyc_strength : undefined,
        'lite',
      );

  const socialProvider = resolveSocialProviderClaim(json);

  return {
    sub: json.sub,
    kyc_verified: kycVerified,
    kyc_strength: kycStrength,
    ...(parsedUserInfoRecordsMatchStatus
      ? { records_match_status: parsedUserInfoRecordsMatchStatus }
      : {}),
    ...(typeof json.hardware_key_verified === 'boolean'
      ? { hardware_key_verified: json.hardware_key_verified }
      : {}),
    kyc_lane:
      typeof json.kyc_lane === 'string' && json.kyc_lane.trim()
        ? json.kyc_lane.trim()
        : kycVerified
          ? 'default_id_sms'
          : 'none',
    ...(typeof json.country === 'string' && json.country.trim()
      ? { country: json.country.trim() }
      : kycVerified
        ? { country: 'AU' }
        : {}),
    verified_factors: Array.isArray(json.verified_factors)
      ? json.verified_factors.filter((x): x is string => typeof x === 'string')
      : [],
    ...(parsedUserInfoEmail ? { email: parsedUserInfoEmail } : {}),
    ...(parsedUserInfoEmailVerified !== undefined
      ? { email_verified: parsedUserInfoEmailVerified }
      : {}),
    ...(typeof json.name === 'string' && json.name.trim() ? { name: json.name.trim() } : {}),
    ...(json.sso_authenticated === true ? { sso_authenticated: true } : {}),
    ...(socialProvider ? { social_provider: socialProvider } : {}),
    ...(typeof json.org_id === 'string' ? { org_id: json.org_id } : {}),
    ...(json.external_org_id === null || typeof json.external_org_id === 'string'
      ? { external_org_id: json.external_org_id }
      : {}),
    ...(typeof json.org_name === 'string' ? { org_name: json.org_name } : {}),
    ...(json.org_verification_tier === 'standard' ||
    json.org_verification_tier === 'kyb_verified' ||
    json.org_verification_tier === 'regulated_enterprise'
      ? { org_verification_tier: json.org_verification_tier }
      : {}),
    ...(typeof json.idp_provider === 'string' ? { idp_provider: json.idp_provider } : {}),
    ...(json.idp_protocol === 'oidc' || json.idp_protocol === 'saml'
      ? { idp_protocol: json.idp_protocol }
      : {}),
    ...(Array.isArray(json.groups)
      ? { groups: json.groups.filter((x): x is string => typeof x === 'string') }
      : {}),
    ...(Array.isArray(json.roles)
      ? { roles: json.roles.filter((x): x is string => typeof x === 'string') }
      : {}),
    ...(typeof json.acr === 'string' ? { acr: json.acr } : {}),
    amr: Array.isArray(json.amr) ? json.amr.filter((x): x is string => typeof x === 'string') : [],
  };
}

export interface Pass23LoginStepUpOptions {
  /** Minimum 23Pass identity assurance tier required (`'lite' | 'standard' | 'strong'`). */
  minStrength?: KycStrength;
  /** Require a verified physical FIDO2 security key (`hardware_key_verified === true`). */
  requireHardwareKey?: boolean;
}

/**
 * Returns true strictly when verified 23Pass Login claims represent a KYC-verified human session
 * (rejecting social-only and IdP-only SSO sessions). Useful for gating sensitive actions when
 * your app allows low-friction social login (`allowSocialLogin: true`) for general browsing.
 */
export function isPass23KycVerifiedClaims(
  claims: Pick<Pass23LoginClaims, 'kyc_verified' | 'kyc_strength'>,
): boolean {
  return (
    claims.kyc_verified === true &&
    (claims.kyc_strength === 'lite' ||
      claims.kyc_strength === 'standard' ||
      claims.kyc_strength === 'strong')
  );
}

/**
 * Evaluates whether verified 23Pass Login claims satisfy a high-assurance step-up policy
 * (KYC verification + optional `minStrength` + optional FIDO2 `requireHardwareKey`).
 */
export function satisfiesPass23LoginStepUp(
  claims: Pick<Pass23LoginClaims, 'kyc_verified' | 'kyc_strength' | 'hardware_key_verified'>,
  options: Pass23LoginStepUpOptions = {},
): boolean {
  if (!isPass23KycVerifiedClaims(claims)) {
    return false;
  }
  const minStrength = options.minStrength ?? 'lite';
  if (claims.kyc_strength === 'none' || !satisfiesIdentityStrength(claims.kyc_strength, minStrength)) {
    return false;
  }
  if (options.requireHardwareKey && claims.hardware_key_verified !== true) {
    return false;
  }
  return true;
}
