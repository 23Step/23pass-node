import {
  createCachedLocalJwkSet,
  sealEdgeSessionToken,
  unsealEdgeSessionToken,
  verifyEdgeJwt,
  type JSONWebKeySet,
  type LocalJwkResolver,
} from './crypto.js';
import {
  CALLBACK_NEXT_PARAM,
  CALLBACK_PATH,
  CALLBACK_TOKEN_PARAM,
  DEFAULT_SESSION_TTL_DAYS,
  DEV_SESSION_COOKIE_NAME,
  PASS23_DEFAULT_AUTH_ORIGIN,
  PASS23_HEADERS,
  POLICY_SYNC_DEFAULT_INTERVAL_MS,
  SESSION_COOKIE_NAME,
} from './constants.js';
import {
  canonicalizePathname,
  compileRouteMatcher,
  inferClaimKycStrength,
  isInteractiveIdentityLane,
  isIpInAllowlist,
  isLiteIdentityLane,
  matchesBypassPath,
  normalizeHostname,
  normalizeKycStrength,
  sanitizeRelativeNextPath,
  satisfiesIdentityStrength,
} from './route-matcher.js';
import {
  parseSdkPolicySnapshot,
  type GatePolicy,
  type KycStrength,
  type Pass23EdgeJwtClaims,
  type ProtectedRouteRule,
  type RouteStrategy,
  type SdkPolicySnapshot,
  type SdkVerifyTokenResponse,
  type TenantMode,
} from './types.js';

export {
  CALLBACK_NEXT_PARAM,
  CALLBACK_PATH,
  CALLBACK_TOKEN_PARAM,
  DEFAULT_SESSION_TTL_DAYS,
  DEV_SESSION_COOKIE_NAME,
  PASS23_DEFAULT_AUTH_ORIGIN,
  PASS23_HEADERS,
  POLICY_SYNC_DEFAULT_INTERVAL_MS,
  SESSION_COOKIE_NAME,
} from './constants.js';
export {
  PQC_SESSION_TOKEN_PREFIX,
  createCachedLocalJwkSet,
  isPqcSealedSessionToken,
  sealEdgeSessionToken,
  unsealEdgeSessionToken,
  verifyEdgeJwt,
  type CachedPqcPublicKey,
  type JWK,
  type JSONWebKeySet,
  type LocalJwkResolver,
  type VerifyEdgeJwtErrorCode,
  type VerifyEdgeJwtOptions,
  type VerifyEdgeJwtResult,
} from './crypto.js';
export {
  KYC_STRENGTH_RANK,
  canonicalizePathname,
  compilePathMatcher,
  compileRouteMatcher,
  inferClaimKycStrength,
  isInteractiveIdentityLane,
  isIpInAllowlist,
  isLiteIdentityLane,
  matchesBypassPath,
  normalizeHostname,
  normalizeKycStrength,
  sanitizeRelativeNextPath,
  satisfiesIdentityStrength,
  type CompiledPathMatcher,
  type CompiledRouteMatcher,
} from './route-matcher.js';
export {
  parseSdkPolicySnapshot,
  type GatePolicy,
  type HttpMethod,
  type IdentityLane,
  type KycStrength,
  type Pass23EdgeJwtClaims,
  type ProtectedRouteRule,
  type RouteStrategy,
  type SdkPolicySnapshot,
  type SdkVerificationLane,
  type SdkVerifyTokenResponse,
  type TenantMode,
  type TenantStatus,
  type UnauthAction,
} from './types.js';

export interface Pass23FallbackPolicy {
  hostname: string;
  mode?: TenantMode;
  route_strategy?: RouteStrategy;
  protected_routes?: ProtectedRouteRule[];
  gate_policy?: GatePolicy;
  min_identity_strength?: KycStrength;
  session_ttl_days?: number;
  block_au_vpns?: boolean;
  allow_verified_bots?: boolean;
  allowed_bot_categories?: string[];
  fail_open?: boolean;
  bypass_paths?: string[];
  ip_allowlist?: string[];
  jwks?: JSONWebKeySet;
  au_vpn_asns?: number[];
}

export interface CloudflareRequestCf {
  country?: string;
  asn?: number | string;
  verifiedBotCategory?: string;
}

export interface CloudflareIncomingRequest extends Request {
  readonly cf?: CloudflareRequestCf;
}

export interface CloudflareExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

export interface CloudflarePagesContextLike<Env = Record<string, unknown>> {
  request: CloudflareIncomingRequest;
  env: Env;
  next: (input?: Request | string, init?: RequestInit) => Promise<Response>;
  waitUntil: (promise: Promise<unknown>) => void;
  data: Record<string, unknown>;
}

export interface Pass23EvaluateOptions {
  /**
   * Background task hook for edge/serverless runtimes (e.g. Cloudflare Workers `ctx.waitUntil`,
   * Next.js `NextFetchEvent.waitUntil`) so stale-while-revalidate policy refreshes finish after
   * the HTTP response is sent.
   */
  waitUntil?: (promise: Promise<unknown>) => void;
  /**
   * Trust `X-Forwarded-Host` and `X-Forwarded-Proto` when resolving the public URL behind
   * reverse proxies. Even when false, forwarded hosts that match the policy's configured
   * hostname are safely honored so reverse-proxied Hono/Fetch apps preserve `return_to`.
   */
  trustForwardedHost?: boolean;
}

export type TrustedGeoProvider = 'auto' | 'cloudflare' | 'vercel' | 'cloudfront' | 'gcp' | 'none';

export interface Pass23MiddlewareConfig {
  /** Publishable Site Key (`pk_live_...`). */
  siteKey: string;
  /** Secret Key (`sk_live_...`) — kept strictly server-side in environment variables. */
  secretKey: string;
  /** 23Pass verification origin (default `https://auth.23pass.com.au`). */
  authOrigin?: string;
  /** Optional local secret for sealing the AES-256-GCM session cookie (defaults to `secretKey`). */
  cookieSecret?: string;
  /** Override trusted-device cookie lifetime in days (0–90; defaults to Dashboard setting, usually 30). */
  sessionDays?: number;
  /** Override fail-open behavior during 23Pass outages (defaults to Dashboard setting). */
  failOpen?: boolean;
  /** Background ETag policy sync interval in ms (default 60_000). */
  policySyncIntervalMs?: number;
  /** HTTP timeout in ms when fetching policy snapshots (default 2000). */
  policyFetchTimeoutMs?: number;
  /** Optional static fallback policy used if server cold-starts during a 23Pass outage or in `localOnly` mode. */
  fallbackPolicy?: Pass23FallbackPolicy;
  /** When true, never fetches remote policy from the 23Pass Dashboard (100% GitOps/local). */
  localOnly?: boolean;
  /** Allow non-HTTPS dev cookies on localhost (auto-detected for `localhost` / `127.0.0.1`). */
  allowInsecureLocalCookie?: boolean;
  /** Trust `X-Forwarded-Host` and `X-Forwarded-Proto` when running behind a reverse proxy. */
  trustForwardedHost?: boolean;
  /**
   * Pin which upstream CDN/platform geo headers are trusted (`'cloudflare' | 'vercel' | 'cloudfront' | 'gcp' | 'none'`).
   * Defaults to `'auto'`, which trusts native `request.cf` on Cloudflare Workers and fails closed if
   * multiple CDN country headers disagree (preventing cross-CDN `CF-IPCountry: AU` header spoofing).
   */
  trustedGeoProvider?: TrustedGeoProvider;
  /** Optional custom fetch implementation (handy for testing). */
  fetchImpl?: typeof fetch;
}

export interface Pass23RequestContext {
  verified: boolean;
  decision:
    | 'unmatched_passthrough'
    | 'bypass_path'
    | 'ip_allowlist'
    | 'verified_bot'
    | 'verified_cookie'
    | 'domestic_fastpath'
    | 'monitor_would_gate'
    | 'fail_open';
  country: string;
  asn: number | null;
  route: string;
  lane?: string;
  strength?: KycStrength;
  userId?: string;
  botCategory?: string;
  failOpenState?: 'standby' | 'triggered';
  failOpenReason?: string;
}

export type Pass23EvaluationOutcome =
  | { action: 'allow'; context: Pass23RequestContext }
  | { action: 'respond'; response: Response; context?: Pass23RequestContext };

export interface VerifyPass23TokenInput {
  token: string;
  secretKey: string;
  authOrigin?: string;
  ip?: string;
  expectedHostname?: string;
  requiredStrength?: KycStrength;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

interface CompiledPolicyState {
  snapshot: SdkPolicySnapshot;
  routeMatcher: ReturnType<typeof compileRouteMatcher>;
  jwkResolver: LocalJwkResolver | null;
  auVpnAsns: Set<number>;
  allowedBotCategories: Set<string>;
  etag: string | null;
  fetchedAtMs: number;
}

function normalizeOrigin(raw?: string): string {
  return (raw || PASS23_DEFAULT_AUTH_ORIGIN).trim().replace(/\/+$/, '');
}

function parseCookies(cookieHeader: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (key) {
      try {
        map.set(key, decodeURIComponent(value));
      } catch {
        map.set(key, value);
      }
    }
  }
  return map;
}

function isLocalHostname(host: string): boolean {
  const lower = host.trim().toLowerCase();
  return (
    lower === 'localhost' ||
    lower.startsWith('localhost:') ||
    lower === '127.0.0.1' ||
    lower.startsWith('127.0.0.1:') ||
    lower === '[::1]' ||
    lower.startsWith('[::1]:')
  );
}

function isBrowserNavigationRequest(headers: Headers, method: string): boolean {
  if (method !== 'GET' && method !== 'HEAD') return false;
  const secFetchMode = (headers.get('Sec-Fetch-Mode') ?? '').toLowerCase();
  if (secFetchMode === 'navigate') return true;
  const accept = (headers.get('Accept') ?? '').toLowerCase();
  return accept.includes('text/html');
}

function parsePositiveInt(raw: number | string | null | undefined): number | null {
  if (typeof raw === 'number') {
    return Number.isInteger(raw) && raw > 0 ? raw : null;
  }
  if (typeof raw === 'string') {
    const parsed = Number.parseInt(raw.trim(), 10);
    return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
  }
  return null;
}

function isSafeHostHeader(host: string): boolean {
  return host.length > 0 && host.length <= 255 && !/[\s/\\?#@]/.test(host);
}

function resolveEffectiveRequestUrl(
  request: Request,
  policyHostname: string | null,
  trustForwardedHost: boolean,
): URL {
  const url = new URL(request.url);
  const rawForwardedHost = request.headers.get('X-Forwarded-Host')?.split(',')[0]?.trim() ?? '';
  const rawForwardedProto = (
    request.headers.get('X-Forwarded-Proto')?.split(',')[0]?.trim() ?? ''
  ).toLowerCase();

  let trustedHostApplied = false;
  if (rawForwardedHost && isSafeHostHeader(rawForwardedHost)) {
    if (trustForwardedHost) {
      url.host = rawForwardedHost;
      trustedHostApplied = true;
    } else if (policyHostname) {
      const normFwd = normalizeHostname(rawForwardedHost);
      const normPolicy = normalizeHostname(policyHostname);
      if (
        normFwd === normPolicy ||
        normFwd.replace(/^www\./, '') === normPolicy.replace(/^www\./, '')
      ) {
        url.host = rawForwardedHost;
        trustedHostApplied = true;
      }
    }
  }

  if (rawForwardedProto === 'https' || rawForwardedProto === 'http') {
    if (
      trustForwardedHost ||
      trustedHostApplied ||
      (url.protocol === 'http:' && rawForwardedProto === 'https' && !isLocalHostname(url.host))
    ) {
      url.protocol = `${rawForwardedProto}:`;
    }
  }

  return url;
}

function isInteractiveSessionLane(
  lane: string | undefined,
): lane is 'default_id_sms' | 'default_id_bank' | 'lite_sms' | 'lite_bank' | 'strong_id_sms_bank' {
  return isInteractiveIdentityLane(lane);
}

function readValidIsoCountry(raw: string | null | undefined): string | null {
  const normalized = (raw ?? '').trim().toUpperCase();
  return /^[A-Z]{2}$/.test(normalized) ? normalized : null;
}

function extractClientGeo(
  request: CloudflareIncomingRequest,
  allowDevHeaders: boolean,
  trustedGeoProvider: TrustedGeoProvider = 'auto',
): {
  country: string;
  asn: number | null;
  asns: number[];
  geoConflict: boolean;
  clientIp: string | null;
  verifiedBotCategory: string | null;
} {
  const headers = request.headers;
  const cf = request.cf;

  const devCountry = allowDevHeaders
    ? readValidIsoCountry(headers.get(PASS23_HEADERS.DEV_COUNTRY))
    : null;
  const nativeCfCountry =
    trustedGeoProvider === 'auto' || trustedGeoProvider === 'cloudflare'
      ? readValidIsoCountry(typeof cf?.country === 'string' ? cf.country : null)
      : null;

  let country = 'XX';
  let geoConflict = false;

  if (devCountry) {
    country = devCountry;
  } else if (trustedGeoProvider === 'none') {
    country = 'XX';
  } else if (nativeCfCountry) {
    country = nativeCfCountry;
  } else {
    const candidateHeaderNames: readonly string[] =
      trustedGeoProvider === 'cloudflare'
        ? ['CF-IPCountry', PASS23_HEADERS.CF_COUNTRY]
        : trustedGeoProvider === 'vercel'
          ? ['X-Vercel-IP-Country']
          : trustedGeoProvider === 'cloudfront'
            ? ['CloudFront-Viewer-Country']
            : trustedGeoProvider === 'gcp'
              ? ['X-Client-Geo-Country', 'X-AppEngine-Country']
              : [
                  'CF-IPCountry',
                  PASS23_HEADERS.CF_COUNTRY,
                  'X-Vercel-IP-Country',
                  'CloudFront-Viewer-Country',
                  'X-Client-Geo-Country',
                  'X-AppEngine-Country',
                ];

    const distinctCountries: string[] = [];
    for (const headerName of candidateHeaderNames) {
      const val = readValidIsoCountry(headers.get(headerName));
      if (val && !distinctCountries.includes(val)) {
        distinctCountries.push(val);
      }
    }

    if (distinctCountries.length === 1) {
      country = distinctCountries[0]!;
    } else if (distinctCountries.length > 1) {
      // Conflicting platform geo headers (e.g. forged CF-IPCountry: AU alongside X-Vercel-IP-Country: US):
      // never grant AU domestic fast-path and prefer a non-AU country so geo-jump revocation still fires.
      geoConflict = true;
      country = distinctCountries.find((code) => code !== 'AU' && code !== 'XX') ?? 'XX';
    }
  }

  const devAsn = allowDevHeaders ? parsePositiveInt(headers.get(PASS23_HEADERS.DEV_ASN)) : null;
  const nativeCfAsn =
    trustedGeoProvider === 'auto' || trustedGeoProvider === 'cloudflare'
      ? parsePositiveInt(cf?.asn)
      : null;

  const asns: number[] = [];
  const pushAsn = (val: number | null) => {
    if (val !== null && !asns.includes(val)) {
      asns.push(val);
    }
  };

  if (devAsn !== null) {
    pushAsn(devAsn);
  } else if (trustedGeoProvider === 'none') {
    // Untrusted headers ignored
  } else if (nativeCfAsn !== null) {
    pushAsn(nativeCfAsn);
  } else if (trustedGeoProvider === 'cloudflare') {
    pushAsn(parsePositiveInt(headers.get(PASS23_HEADERS.CF_ASN)));
  } else if (
    trustedGeoProvider === 'vercel' ||
    trustedGeoProvider === 'cloudfront' ||
    trustedGeoProvider === 'gcp'
  ) {
    pushAsn(parsePositiveInt(headers.get('X-Client-ASN')));
  } else {
    pushAsn(parsePositiveInt(headers.get(PASS23_HEADERS.CF_ASN)));
    pushAsn(parsePositiveInt(headers.get('X-Client-ASN')));
  }
  const asn = asns[0] ?? null;

  const devBotCategory = allowDevHeaders
    ? (headers.get(PASS23_HEADERS.DEV_BOT_CATEGORY) ?? '').trim()
    : '';
  const cfBotCategory =
    typeof cf?.verifiedBotCategory === 'string' ? cf.verifiedBotCategory.trim() : '';
  const verifiedBotCategory = devBotCategory || cfBotCategory || null;

  const clientIp =
    headers.get('CF-Connecting-IP')?.trim() ||
    headers.get('X-Real-IP')?.trim() ||
    headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ||
    null;

  return { country, asn, asns, geoConflict, clientIp, verifiedBotCategory };
}

function buildSnapshotFromFallback(
  siteKey: string,
  authOrigin: string,
  fallback: Pass23FallbackPolicy,
): SdkPolicySnapshot {
  return {
    version: 1,
    site_key: siteKey,
    hostname: normalizeHostname(fallback.hostname),
    display_name: fallback.hostname,
    status: 'active',
    mode: fallback.mode ?? 'enforce',
    route_strategy: fallback.route_strategy ?? 'protect_listed',
    protected_routes: fallback.protected_routes ?? [],
    gate_policy: fallback.gate_policy ?? 'foreign_only',
    min_identity_strength: fallback.min_identity_strength ?? 'standard',
    session_ttl_days: fallback.session_ttl_days ?? DEFAULT_SESSION_TTL_DAYS,
    block_au_vpns: fallback.block_au_vpns ?? true,
    allow_verified_bots: fallback.allow_verified_bots ?? true,
    fail_open: fallback.fail_open ?? false,
    allowed_bot_categories: fallback.allowed_bot_categories ?? ['Search Engine Crawler'],
    bypass_paths: fallback.bypass_paths ?? [],
    ip_allowlist: fallback.ip_allowlist ?? [],
    auth_origin: authOrigin,
    jwks: (fallback.jwks ?? { keys: [] }) as { keys: Array<Record<string, unknown>> },
    au_vpn_asns: fallback.au_vpn_asns ?? [],
    updated_at: new Date().toISOString(),
  };
}

function compilePolicy(snapshot: SdkPolicySnapshot, etag: string | null): CompiledPolicyState {
  const jwkKeys = snapshot.jwks?.keys ?? [];
  const jwkResolver =
    jwkKeys.length > 0 ? createCachedLocalJwkSet(snapshot.jwks as JSONWebKeySet) : null;
  return {
    snapshot,
    routeMatcher: compileRouteMatcher(snapshot.protected_routes),
    jwkResolver,
    auVpnAsns: new Set<number>(snapshot.au_vpn_asns ?? []),
    allowedBotCategories: new Set<string>(
      (snapshot.allowed_bot_categories ?? [])
        .map((c) => c.trim().toLowerCase())
        .filter(Boolean),
    ),
    etag,
    fetchedAtMs: Date.now(),
  };
}

/**
 * Action Widget server-side helper: verifies a one-time `23pass_token` submitted by the browser SDK
 * against `POST https://auth.23pass.com.au/api/v1/verify` with zero local crypto setup.
 */
export async function verifyPass23Token(
  input: VerifyPass23TokenInput,
): Promise<SdkVerifyTokenResponse> {
  const token = (input.token ?? '').trim();
  if (!token) {
    return { valid: false, code: 'missing_token', error: 'Missing 23pass_token' };
  }
  const authOrigin = normalizeOrigin(input.authOrigin);
  const fetchImpl = input.fetchImpl ?? fetch;
  const timeoutMs = input.timeoutMs ?? 3000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${authOrigin}/api/v1/verify`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${input.secretKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        token,
        ...(input.ip ? { ip: input.ip } : {}),
        ...(input.expectedHostname ? { expected_hostname: input.expectedHostname } : {}),
        ...(input.requiredStrength ? { required_strength: input.requiredStrength } : {}),
      }),
      signal: controller.signal,
    });
    const payload = (await res.json().catch(() => null)) as SdkVerifyTokenResponse | null;
    if (!payload) {
      return {
        valid: false,
        code: 'invalid_upstream_response',
        error: `23Pass verify API returned HTTP ${res.status}`,
      };
    }
    return payload;
  } catch (err) {
    return {
      valid: false,
      code: 'network_error',
      error: err instanceof Error ? err.message : 'Unable to reach 23Pass verify API',
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Stateful Route Guard engine:
 * - Syncs route & policy configuration live from the 23Pass Dashboard (`GET /api/v1/policy` + `ETag`)
 * - Verifies `v2pqc.` AES-256-GCM trusted-device cookies locally in `< 0.1 ms` (0 network calls)
 * - Auto-revokes AU cookies if replayed from a foreign country or commercial AU VPN ASN
 * - Handles `/__23pass/callback` handoff redemption offline using cached JWKS + replay guard
 */
export class Pass23Guard {
  private readonly config: Pass23MiddlewareConfig;
  private readonly authOrigin: string;
  private readonly cookieSecret: string;
  private readonly fetchImpl: typeof fetch;
  private readonly syncIntervalMs: number;
  private readonly fetchTimeoutMs: number;
  private compiled: CompiledPolicyState | null = null;
  private inflightSync: Promise<CompiledPolicyState | null> | null = null;
  private readonly consumedJtis = new Map<string, number>();

  constructor(config: Pass23MiddlewareConfig) {
    this.config = config;
    this.authOrigin = normalizeOrigin(config.authOrigin);
    this.cookieSecret = config.cookieSecret || config.secretKey;
    this.fetchImpl = config.fetchImpl ?? fetch;
    this.syncIntervalMs = config.policySyncIntervalMs ?? POLICY_SYNC_DEFAULT_INTERVAL_MS;
    this.fetchTimeoutMs = config.policyFetchTimeoutMs ?? 2000;

    if (config.fallbackPolicy) {
      this.compiled = compilePolicy(
        buildSnapshotFromFallback(config.siteKey, this.authOrigin, config.fallbackPolicy),
        null,
      );
      // Mark fetchedAtMs=0 so first request triggers a fresh live sync unless localOnly
      if (!config.localOnly) {
        this.compiled.fetchedAtMs = 0;
      }
    }
  }

  private recordAndCheckReplay(jti: string, expUnixSec: number): boolean {
    const nowSec = Math.floor(Date.now() / 1000);
    if (this.consumedJtis.size > 4096) {
      for (const [k, exp] of this.consumedJtis.entries()) {
        if (exp <= nowSec) this.consumedJtis.delete(k);
      }
    }
    if (this.consumedJtis.has(jti)) {
      return false;
    }
    this.consumedJtis.set(jti, expUnixSec);
    return true;
  }

  async syncPolicy(force = false): Promise<CompiledPolicyState | null> {
    if (this.config.localOnly) {
      return this.compiled;
    }
    const now = Date.now();
    if (!force && this.compiled && now - this.compiled.fetchedAtMs < this.syncIntervalMs) {
      return this.compiled;
    }
    if (this.inflightSync) {
      return this.inflightSync;
    }

    this.inflightSync = (async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.fetchTimeoutMs);
      try {
        const headers: Record<string, string> = {
          Authorization: `Bearer ${this.config.secretKey}`,
          Accept: 'application/json',
        };
        if (this.compiled?.etag) {
          headers['If-None-Match'] = this.compiled.etag;
        }
        const res = await this.fetchImpl(`${this.authOrigin}/api/v1/policy`, {
          method: 'GET',
          headers,
          signal: controller.signal,
        });
        if (res.status === 304 && this.compiled) {
          this.compiled.fetchedAtMs = Date.now();
          return this.compiled;
        }
        if (!res.ok) {
          return this.compiled;
        }
        const raw = await res.json();
        const parsed = parseSdkPolicySnapshot(raw);
        if (!parsed) {
          return this.compiled;
        }
        this.compiled = compilePolicy(parsed, res.headers.get('ETag'));
        return this.compiled;
      } catch {
        // Stale-while-error: continue using last known good policy during any 23Pass outage
        return this.compiled;
      } finally {
        clearTimeout(timer);
        this.inflightSync = null;
      }
    })();

    return this.inflightSync;
  }

  private async ensurePolicy(
    waitUntil?: (promise: Promise<unknown>) => void,
  ): Promise<CompiledPolicyState | null> {
    if (this.compiled) {
      // Stale-while-revalidate in the background so requests never block on policy refresh.
      // On Cloudflare Workers / Edge runtimes, pass `ctx.waitUntil` so the refresh is not cancelled.
      if (!this.config.localOnly && Date.now() - this.compiled.fetchedAtMs >= this.syncIntervalMs) {
        const refresh = this.syncPolicy(false).catch(() => this.compiled);
        if (waitUntil) {
          waitUntil(refresh);
        } else {
          void refresh;
        }
      }
      return this.compiled;
    }
    return this.syncPolicy(true);
  }

  private async handleCallback(
    request: Request,
    url: URL,
    policy: CompiledPolicyState,
  ): Promise<Response> {
    const method = request.method.toUpperCase();
    let token = url.searchParams.get(CALLBACK_TOKEN_PARAM)?.trim() ?? '';
    let nextPath = sanitizeRelativeNextPath(url.searchParams.get(CALLBACK_NEXT_PARAM));

    if (method === 'POST') {
      const ct = (request.headers.get('Content-Type') ?? '').toLowerCase();
      if (ct.includes('application/x-www-form-urlencoded')) {
        const form = new URLSearchParams(await request.text());
        token = form.get(CALLBACK_TOKEN_PARAM)?.trim() || token;
        nextPath = sanitizeRelativeNextPath(form.get(CALLBACK_NEXT_PARAM) || nextPath);
      } else if (ct.includes('application/json')) {
        const body = (await request.json().catch(() => null)) as {
          pass_token?: string;
          next?: string;
        } | null;
        token = body?.pass_token?.trim() || token;
        nextPath = sanitizeRelativeNextPath(body?.next || nextPath);
      }
    }

    if (!token) {
      return Response.json({ error: 'Missing pass_token' }, { status: 400 });
    }

    const expectedHost = policy.snapshot.hostname;
    const expectedIssuer = normalizeOrigin(policy.snapshot.auth_origin || this.authOrigin);

    let claims: Pass23EdgeJwtClaims | null = null;

    if (policy.jwkResolver) {
      const localCheck = await verifyEdgeJwt(token, policy.jwkResolver, {
        expectedIssuer,
        expectedAudience: expectedHost,
      });
      if (!localCheck.valid) {
        return Response.json(
          { error: 'Invalid or expired 23Pass verification token', code: localCheck.code },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      if (
        !isInteractiveSessionLane(localCheck.claims.kyc_lane) ||
        localCheck.claims.token_use === 'sdk_action'
      ) {
        return Response.json(
          {
            error: 'Only interactive 23Pass verification tokens can establish a session cookie',
            code: 'invalid_token_lane',
          },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      if (!this.recordAndCheckReplay(localCheck.claims.jti, localCheck.claims.exp)) {
        return Response.json(
          { error: 'This 23Pass handoff token has already been redeemed', code: 'token_replayed' },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      claims = localCheck.claims;
    } else {
      const remote = await verifyPass23Token({
        token,
        secretKey: this.config.secretKey,
        authOrigin: this.authOrigin,
        expectedHostname: expectedHost,
        requiredStrength: 'lite',
        fetchImpl: this.fetchImpl,
      });
      if (!remote.valid || !remote.user_id || !remote.jti) {
        return Response.json(
          { error: remote.error ?? 'Invalid 23Pass verification token', code: remote.code },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      if (!isInteractiveSessionLane(remote.kyc_lane) || remote.token_use === 'sdk_action') {
        return Response.json(
          {
            error: 'Only interactive 23Pass verification tokens can establish a session cookie',
            code: 'invalid_token_lane',
          },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      const nowSec = Math.floor(Date.now() / 1000);
      claims = {
        iss: expectedIssuer,
        sub: remote.user_id,
        aud: expectedHost,
        iat: nowSec,
        exp: nowSec + 12 * 3600,
        jti: remote.jti,
        kyc_verified: true,
        kyc_lane: remote.kyc_lane,
        kyc_strength: isLiteIdentityLane(remote.kyc_lane)
          ? 'lite'
          : remote.kyc_lane === 'strong_id_sms_bank'
            ? 'strong'
            : (remote.kyc_strength ?? 'standard'),
        country: remote.country ?? 'AU',
      };
    }

    const sessionDays = Math.max(
      1,
      Math.min(90, this.config.sessionDays ?? policy.snapshot.session_ttl_days ?? DEFAULT_SESSION_TTL_DAYS),
    );
    const maxAgeSeconds = sessionDays * 24 * 60 * 60;
    const nowSec = Math.floor(Date.now() / 1000);
    const sessionClaims: Pass23EdgeJwtClaims = {
      ...claims,
      iat: nowSec,
      exp: nowSec + maxAgeSeconds,
      token_use: 'session',
    };

    const sealed = await sealEdgeSessionToken(sessionClaims, this.cookieSecret);
    const insecureLocal =
      this.config.allowInsecureLocalCookie === true ||
      (url.protocol === 'http:' && isLocalHostname(url.host));
    const cookieName = insecureLocal ? DEV_SESSION_COOKIE_NAME : SESSION_COOKIE_NAME;
    const cookieAttrs = [
      `${cookieName}=${sealed}`,
      'Path=/',
      `Max-Age=${maxAgeSeconds}`,
      'HttpOnly',
      'SameSite=Lax',
      ...(insecureLocal ? [] : ['Secure']),
    ].join('; ');

    return new Response(null, {
      status: method === 'POST' ? 303 : 302,
      headers: {
        Location: nextPath,
        'Set-Cookie': cookieAttrs,
        'Cache-Control': 'no-store',
      },
    });
  }

  async evaluateRequest(
    request: CloudflareIncomingRequest,
    options?: Pass23EvaluateOptions,
  ): Promise<Pass23EvaluationOutcome> {
    const rawUrl = new URL(request.url);
    const method = request.method.toUpperCase();
    const policy = await this.ensurePolicy(options?.waitUntil);
    const effectiveFailOpen = this.config.failOpen ?? policy?.snapshot.fail_open ?? false;
    const allowDevHeaders =
      this.config.allowInsecureLocalCookie === true || isLocalHostname(rawUrl.host);
    const geo = extractClientGeo(
      request,
      allowDevHeaders,
      this.config.trustedGeoProvider ?? 'auto',
    );
    const trustForwardedHost = options?.trustForwardedHost ?? this.config.trustForwardedHost ?? false;
    const url = resolveEffectiveRequestUrl(
      request,
      policy?.snapshot.hostname ?? null,
      trustForwardedHost,
    );

    if (!policy) {
      if (effectiveFailOpen) {
        return {
          action: 'allow',
          context: {
            verified: false,
            decision: 'fail_open',
            country: geo.country,
            asn: geo.asn,
            route: '/*',
            failOpenState: 'triggered',
            failOpenReason: 'policy_unavailable',
          },
        };
      }
      return {
        action: 'respond',
        response: Response.json(
          { error: '23pass_policy_unavailable', message: '23Pass policy is temporarily unavailable.' },
          { status: 503, headers: { 'Cache-Control': 'no-store' } },
        ),
      };
    }

    const snap = policy.snapshot;
    if (snap.status === 'disabled') {
      return {
        action: 'allow',
        context: {
          verified: false,
          decision: 'unmatched_passthrough',
          country: geo.country,
          asn: geo.asn,
          route: 'disabled',
        },
      };
    }

    // 1. Dedicated callback handoff (`/__23pass/callback`)
    if (url.pathname === CALLBACK_PATH) {
      return {
        action: 'respond',
        response: await this.handleCallback(request, url, policy),
      };
    }

    // 2. Canonicalize pathname & check selective route match
    const canonicalPath = canonicalizePathname(url.pathname);
    let matchedRule: ProtectedRouteRule | null = null;
    if (snap.route_strategy === 'protect_listed') {
      matchedRule = policy.routeMatcher.match(canonicalPath, method);
      if (!matchedRule) {
        return {
          action: 'allow',
          context: {
            verified: false,
            decision: 'unmatched_passthrough',
            country: geo.country,
            asn: geo.asn,
            route: 'public',
          },
        };
      }
    }
    const routeLabel = matchedRule?.pattern ?? '/*';

    // 3. Bypass paths & IP allowlist
    if (matchesBypassPath(canonicalPath, snap.bypass_paths)) {
      return {
        action: 'allow',
        context: {
          verified: false,
          decision: 'bypass_path',
          country: geo.country,
          asn: geo.asn,
          route: routeLabel,
        },
      };
    }
    if (geo.clientIp && isIpInAllowlist(geo.clientIp, snap.ip_allowlist)) {
      return {
        action: 'allow',
        context: {
          verified: false,
          decision: 'ip_allowlist',
          country: geo.country,
          asn: geo.asn,
          route: routeLabel,
        },
      };
    }

    const effectiveGatePolicy: GatePolicy = matchedRule?.gate_policy ?? snap.gate_policy;
    const requiredStrength = normalizeKycStrength(
      matchedRule?.min_identity_strength ?? snap.min_identity_strength,
      'standard',
    );
    const matchedVpnAsn =
      geo.asns.find((candidate) => policy.auVpnAsns.has(candidate)) ?? null;
    const effectiveAsn = matchedVpnAsn ?? geo.asn;
    const isAuVpn =
      geo.country === 'AU' &&
      snap.block_au_vpns &&
      matchedVpnAsn !== null;

    // 3b. Verified crawlers/bots allowlist (Cloudflare `request.cf.verifiedBotCategory`)
    // Only applies on `foreign_only` routes so `all_traffic` admin vaults stay strictly human-verified.
    if (
      snap.allow_verified_bots &&
      effectiveGatePolicy === 'foreign_only' &&
      geo.verifiedBotCategory &&
      policy.allowedBotCategories.has(geo.verifiedBotCategory.toLowerCase())
    ) {
      return {
        action: 'allow',
        context: {
          verified: false,
          decision: 'verified_bot',
          country: geo.country,
          asn: geo.asn,
          route: routeLabel,
          botCategory: geo.verifiedBotCategory,
          ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
        },
      };
    }

    // 4. Local <0.1 ms AES-256-GCM session cookie check (with instant geo-jump revocation!)
    const cookies = parseCookies(request.headers.get('Cookie'));
    const rawCookie = cookies.get(SESSION_COOKIE_NAME) ?? cookies.get(DEV_SESSION_COOKIE_NAME);
    if (rawCookie) {
      const check = await unsealEdgeSessionToken(rawCookie, this.cookieSecret, {
        expectedIssuer: normalizeOrigin(snap.auth_origin || this.authOrigin),
        expectedAudience: snap.hostname,
      });
      if (check.valid) {
        const claims = check.claims;
        // Geo-jump defense: if an AU-verified cookie is replayed from a foreign IP, conflicting geo headers, or AU commercial VPN, revoke immediately!
        const jumpedToForeign =
          claims.country === 'AU' &&
          (geo.geoConflict || (geo.country !== 'XX' && geo.country !== 'AU') || isAuVpn);
        const claimStrength = inferClaimKycStrength(
          claims.kyc_strength,
          isInteractiveIdentityLane(claims.kyc_lane) ? claims.kyc_lane : 'default_id_sms',
        );
        if (!jumpedToForeign && satisfiesIdentityStrength(claimStrength, requiredStrength)) {
          return {
            action: 'allow',
            context: {
              verified: true,
              decision: 'verified_cookie',
              country: claims.country,
              asn: effectiveAsn,
              route: routeLabel,
              lane: claims.kyc_lane,
              strength: claimStrength,
              userId: claims.sub,
              ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
            },
          };
        }
      }
    }

    // 5. Domestic Australian fast-path (`foreign_only` + clean AU residential IP)
    if (
      effectiveGatePolicy === 'foreign_only' &&
      !geo.geoConflict &&
      geo.country === 'AU' &&
      !isAuVpn
    ) {
      return {
        action: 'allow',
        context: {
          verified: false,
          decision: 'domestic_fastpath',
          country: 'AU',
          asn: effectiveAsn,
          route: routeLabel,
          ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
        },
      };
    }

    // 6. Monitor Mode: observe without blocking
    if (snap.mode === 'monitor') {
      return {
        action: 'allow',
        context: {
          verified: false,
          decision: 'monitor_would_gate',
          country: geo.country,
          asn: geo.asn,
          route: routeLabel,
        },
      };
    }

    // 7. Enforce: method-aware redirect (GET browser nav) vs JSON 401/403 (API/POST/XHR)
    const verifyParams = new URLSearchParams({
      return_to: url.toString(),
      site_key: snap.site_key,
    });
    if (geo.country && geo.country !== 'XX') verifyParams.set('country', geo.country);
    verifyParams.set(
      'reason',
      isAuVpn ? 'au_vpn' : effectiveGatePolicy === 'all_traffic' ? 'all_traffic' : 'foreign_ip',
    );
    const verifyUrl = `${normalizeOrigin(snap.auth_origin || this.authOrigin)}/verify?${verifyParams.toString()}`;

    const unauthAction = matchedRule?.unauth_action ?? 'auto';
    const shouldRedirect =
      unauthAction === 'redirect' ||
      (unauthAction === 'auto' && isBrowserNavigationRequest(request.headers, method));

    if (shouldRedirect) {
      return {
        action: 'respond',
        response: new Response(null, {
          status: 302,
          headers: {
            Location: verifyUrl,
            'Cache-Control': 'no-store',
          },
        }),
      };
    }

    const status = unauthAction === 'block_403' ? 403 : 401;
    return {
      action: 'respond',
      response: Response.json(
        {
          error: '23pass_verification_required',
          message: '23Pass Australian identity verification is required for this endpoint.',
          verify_url: verifyUrl,
          route: routeLabel,
        },
        {
          status,
          headers: { 'Cache-Control': 'no-store' },
        },
      ),
    };
  }
}

interface CachedGuardEntry {
  guard: Pass23Guard;
  fetchImpl?: typeof fetch;
  fallbackPolicy?: Pass23FallbackPolicy;
}

function getOrCreateCachedGuard(
  cache: Map<string, CachedGuardEntry>,
  config: Pass23MiddlewareConfig,
): Pass23Guard {
  const key = JSON.stringify([
    config.siteKey,
    config.secretKey,
    config.authOrigin ?? '',
    config.cookieSecret ?? '',
    config.sessionDays ?? null,
    config.failOpen ?? null,
    config.policySyncIntervalMs ?? null,
    config.policyFetchTimeoutMs ?? null,
    config.localOnly ?? false,
    config.allowInsecureLocalCookie ?? false,
    config.trustForwardedHost ?? false,
    config.trustedGeoProvider ?? 'auto',
    config.fallbackPolicy?.hostname ?? '',
  ]);
  const existing = cache.get(key);
  if (
    existing &&
    existing.fetchImpl === config.fetchImpl &&
    existing.fallbackPolicy === config.fallbackPolicy
  ) {
    return existing.guard;
  }
  if (cache.size >= 16) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey !== undefined) {
      cache.delete(oldestKey);
    }
  }
  const guard = new Pass23Guard(config);
  cache.set(key, {
    guard,
    fetchImpl: config.fetchImpl,
    fallbackPolicy: config.fallbackPolicy,
  });
  return guard;
}

export interface CloudflareWorkerHandlerOptions<Env> {
  /** Resolve Route Guard config from the Worker `env` (keep `PASS23_SECRET_KEY` in Wrangler secrets). */
  config: (env: Env, request: CloudflareIncomingRequest) => Pass23MiddlewareConfig;
  /**
   * Optional handler invoked when Route Guard allows the request.
   * Defaults to streaming `fetch(request)` directly to the zone's upstream origin.
   */
  onAllow?: (
    request: CloudflareIncomingRequest,
    env: Env,
    ctx: CloudflareExecutionContextLike,
    pass23: Pass23RequestContext,
  ) => Response | Promise<Response>;
  /**
   * When `onAllow` is omitted, optionally attach `X-23Pass-*` verification context headers
   * to the forwarded origin request (default `false`).
   */
  forwardContextHeaders?: boolean;
  /** Optional custom upstream fetch implementation (handy for tests). */
  fetchImpl?: typeof fetch;
}

/**
 * Generic Web Fetch handler (Cloudflare Workers, Bun, Deno, Node Fetch).
 */
export function createPass23Guard(config: Pass23MiddlewareConfig): Pass23Guard {
  return new Pass23Guard(config);
}

/**
 * Native Cloudflare Workers module-worker adapter (`export default createCloudflareWorkerHandler<Env>({ ... })`).
 * - Reads native `request.cf.country`, `request.cf.asn`, and `request.cf.verifiedBotCategory`
 * - Uses `ctx.waitUntil()` for background ETag policy refreshes without losing receiver binding
 * - Reuses an isolate-scoped `Pass23Guard` cache per `env` config
 * - Streams allowed requests straight through to `fetch(request)` (or your custom `onAllow` handler)
 */
export function createCloudflareWorkerHandler<Env = Record<string, unknown>>(
  options: CloudflareWorkerHandlerOptions<Env>,
): {
  fetch(
    request: CloudflareIncomingRequest,
    env: Env,
    ctx: CloudflareExecutionContextLike,
  ): Promise<Response>;
} {
  const guardCache = new Map<string, CachedGuardEntry>();
  const upstreamFetch = options.fetchImpl ?? fetch;

  return {
    async fetch(
      request: CloudflareIncomingRequest,
      env: Env,
      ctx: CloudflareExecutionContextLike,
    ): Promise<Response> {
      const cfg = options.config(env, request);
      const guard = getOrCreateCachedGuard(guardCache, cfg);
      const waitUntil =
        ctx && typeof ctx.waitUntil === 'function'
          ? (promise: Promise<unknown>) => ctx.waitUntil(promise)
          : undefined;

      const result = await guard.evaluateRequest(request, { waitUntil });
      if (result.action === 'respond') {
        return result.response;
      }

      if (options.onAllow) {
        return await options.onAllow(request, env, ctx, result.context);
      }

      if (options.forwardContextHeaders) {
        const headers = new Headers(request.headers);
        headers.delete(PASS23_HEADERS.LANE);
        headers.delete(PASS23_HEADERS.STRENGTH);
        headers.set(PASS23_HEADERS.VERIFIED, result.context.verified ? '1' : '0');
        headers.set(PASS23_HEADERS.DECISION, result.context.decision);
        headers.set(PASS23_HEADERS.COUNTRY, result.context.country);
        headers.set(PASS23_HEADERS.ROUTE, result.context.route);
        if (result.context.lane) headers.set(PASS23_HEADERS.LANE, result.context.lane);
        if (result.context.strength) headers.set(PASS23_HEADERS.STRENGTH, result.context.strength);
        return upstreamFetch(new Request(request, { headers }));
      }

      return upstreamFetch(request);
    },
  };
}

/**
 * Native Cloudflare Pages Functions middleware (`functions/_middleware.ts`):
 * `export const onRequest = createCloudflarePagesMiddleware<Env>((env) => ({ ... }))`.
 * Populates `context.data.pass23` on allowed requests and uses `context.waitUntil()` for policy sync.
 */
export function createCloudflarePagesMiddleware<Env = Record<string, unknown>>(
  resolveConfig: (env: Env, request: CloudflareIncomingRequest) => Pass23MiddlewareConfig,
) {
  const guardCache = new Map<string, CachedGuardEntry>();

  return async function pass23CloudflarePagesMiddleware(
    context: CloudflarePagesContextLike<Env>,
  ): Promise<Response> {
    const cfg = resolveConfig(context.env, context.request);
    const guard = getOrCreateCachedGuard(guardCache, cfg);
    const waitUntil =
      typeof context.waitUntil === 'function'
        ? (promise: Promise<unknown>) => context.waitUntil(promise)
        : undefined;

    const result = await guard.evaluateRequest(context.request, { waitUntil });
    if (result.action === 'respond') {
      return result.response;
    }
    context.data.pass23 = result.context;
    return context.next();
  };
}

/**
 * Drop-in Next.js `middleware.ts` adapter (works on both Node.js and Edge runtimes).
 */
export function createNextMiddleware(config: Pass23MiddlewareConfig) {
  const guard = new Pass23Guard(config);
  return async function pass23NextMiddleware(
    request: CloudflareIncomingRequest,
    event?: { waitUntil?: (promise: Promise<unknown>) => void },
  ): Promise<Response | undefined> {
    const waitUntil =
      event && typeof event.waitUntil === 'function'
        ? (promise: Promise<unknown>) => event.waitUntil!(promise)
        : undefined;
    const result = await guard.evaluateRequest(request, { waitUntil });
    if (result.action === 'respond') {
      return result.response;
    }
    return undefined;
  };
}

/**
 * Drop-in Hono middleware adapter (`app.use('*', createHonoMiddleware({ ... }))`).
 * Works on Cloudflare Workers (pass a `(c) => ({ siteKey: c.env.PASS23_SITE_KEY, ... })` factory
 * and `c.executionCtx.waitUntil` is wired automatically), Node.js, Bun, and Deno.
 */
export function createHonoMiddleware<Env = Record<string, unknown>>(
  configOrResolver:
    | Pass23MiddlewareConfig
    | ((c: {
        env: Env;
        req: { raw: CloudflareIncomingRequest };
      }) => Pass23MiddlewareConfig),
) {
  const staticGuard =
    typeof configOrResolver === 'function' ? null : new Pass23Guard(configOrResolver);
  const guardCache = typeof configOrResolver === 'function' ? new Map<string, CachedGuardEntry>() : null;

  return async function pass23HonoMiddleware(
    c: {
      env?: Env;
      req: { raw: CloudflareIncomingRequest };
      set: (key: string, value: unknown) => void;
      executionCtx?: CloudflareExecutionContextLike;
    },
    next: () => Promise<void>,
  ): Promise<Response | void> {
    const guard =
      staticGuard ??
      getOrCreateCachedGuard(
        guardCache!,
        (configOrResolver as (ctx: {
          env: Env;
          req: { raw: CloudflareIncomingRequest };
        }) => Pass23MiddlewareConfig)({
          env: (c.env ?? {}) as Env,
          req: c.req,
        }),
      );
    let waitUntil: ((promise: Promise<unknown>) => void) | undefined;
    try {
      const execCtx = c.executionCtx;
      if (execCtx && typeof execCtx.waitUntil === 'function') {
        waitUntil = (promise: Promise<unknown>) => execCtx.waitUntil(promise);
      }
    } catch {
      // Hono's `c.executionCtx` getter throws in non-Workers runtimes (Node.js/Bun/Deno)
    }
    const result = await guard.evaluateRequest(c.req.raw, { waitUntil });
    if (result.action === 'respond') {
      return result.response;
    }
    c.set('pass23', result.context);
    await next();
  };
}

/**
 * Drop-in Express / Connect middleware adapter (`app.use(createExpressMiddleware({ ... }))`).
 */
export function createExpressMiddleware(config: Pass23MiddlewareConfig) {
  const guard = new Pass23Guard(config);
  return async function pass23ExpressMiddleware(
    req: {
      method?: string;
      originalUrl?: string;
      url?: string;
      protocol?: string;
      headers: Record<string, string | string[] | undefined>;
      body?: unknown;
      pass23?: Pass23RequestContext;
    },
    res: {
      statusCode: number;
      setHeader(name: string, value: string | string[]): void;
      end(body?: string): void;
    },
    next: (err?: unknown) => void,
  ): Promise<void> {
    try {
      const host = String(req.headers['x-forwarded-host'] ?? req.headers['host'] ?? 'localhost');
      const proto = String(req.headers['x-forwarded-proto'] ?? req.protocol ?? 'https');
      const reqPath = req.originalUrl || req.url || '/';
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v);
        else if (Array.isArray(v) && v.length > 0) headers.set(k, v.join(', '));
      }
      const method = (req.method ?? 'GET').toUpperCase();
      let body: string | undefined;
      if (method === 'POST' && req.body && typeof req.body === 'object') {
        body = JSON.stringify(req.body);
        headers.set('content-type', 'application/json');
      }
      const webReq = new Request(`${proto}://${host}${reqPath}`, {
        method,
        headers,
        ...(body ? { body } : {}),
      });
      const result = await guard.evaluateRequest(webReq);
      if (result.action === 'respond') {
        res.statusCode = result.response.status;
        result.response.headers.forEach((value, key) => {
          res.setHeader(key, value);
        });
        const text = await result.response.text();
        res.end(text);
        return;
      }
      req.pass23 = result.context;
      next();
    } catch (err) {
      next(err);
    }
  };
}
