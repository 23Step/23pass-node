import {
  createCachedLocalJwkSet,
  createProbeChallenge,
  sealEdgeSessionToken,
  signProbeResponseProof,
  toBase64Url,
  unsealEdgeSessionToken,
  verifyEdgeJwt,
  verifyProbeChallenge,
  type JSONWebKeySet,
  type LocalJwkResolver,
} from './crypto.js';
import {
  CALLBACK_NEXT_PARAM,
  CALLBACK_PATH,
  CALLBACK_TOKEN_PARAM,
  DEFAULT_ACTION_SESSION_TTL_SECONDS,
  DEFAULT_SESSION_TTL_DAYS,
  DEV_SESSION_COOKIE_NAME,
  MAX_ACTION_SESSION_TTL_SECONDS,
  MIN_ACTION_SESSION_TTL_SECONDS,
  PASS23_DEFAULT_AUTH_ORIGIN,
  PASS23_HEADERS,
  POLICY_SYNC_DEFAULT_INTERVAL_MS,
  SDK_PACKAGE_NAME,
  SDK_PACKAGE_VERSION,
  SESSION_COOKIE_NAME,
} from './constants.js';
import {
  CONFLICTING_EMAIL_POLICY_HASH_SENTINEL,
  buildProtectedRouteMatchPaths,
  canonicalizePathname,
  compileIpAllowlist,
  compilePathMatcher,
  compileRouteMatcher,
  hasSuspiciousRawPathSyntax,
  inferClaimKycStrength,
  isInteractiveIdentityLane,
  isIpInAllowlist,
  isLiteIdentityLane,
  matchGlobPattern,
  matchesBypassPath,
  mergeProtectedRouteRules,
  normalizeHostname,
  normalizeKycStrength,
  normalizeUncollapsedPathname,
  resolveSdkBiometricAndCountryPolicy,
  stripTrailingChar,
  sanitizeRelativeNextPath,
  satisfiesIdentityStrength,
  type CompiledIpAllowlist,
  type CompiledPathMatcher,
  type NormalizedSdkBiometricPolicy,
} from './route-matcher.js';
import {
  DEFAULT_GEO_CACHE_MAX_ENTRIES,
  DEFAULT_GEO_CACHE_TTL_MS,
  DEFAULT_GEO_LOOKUP_TIMEOUT_MS,
  EdgeGeoLruCache,
  isCloudflareWorkersRuntime,
  normalizeIpToGeoPrefix,
  resolveTrustedClientIp,
  type EdgeGeoCacheEntry,
  type NormalizedClientIp,
  type TrustedGeoProvider,
} from './geo-ip.js';
import {
  parseSdkPolicySnapshot,
  validateOutboundOrigin,
  type GatePolicy,
  type KycStrength,
  type Pass23EdgeJwtClaims,
  type ProtectedRouteRule,
  type RouteStrategy,
  type SdkGeoLookupResponse,
  type SdkPolicySnapshot,
  type SdkVerifyTokenResponse,
  type TenantMode,
} from './types.js';

export {
  CALLBACK_NEXT_PARAM,
  CALLBACK_PATH,
  CALLBACK_TOKEN_PARAM,
  DEFAULT_ACTION_SESSION_TTL_SECONDS,
  DEFAULT_SESSION_TTL_DAYS,
  DEV_SESSION_COOKIE_NAME,
  MAX_ACTION_SESSION_TTL_SECONDS,
  MIN_ACTION_SESSION_TTL_SECONDS,
  PASS23_DEFAULT_AUTH_ORIGIN,
  PASS23_HEADERS,
  POLICY_SYNC_DEFAULT_INTERVAL_MS,
  SESSION_COOKIE_NAME,
} from './constants.js';
export {
  PQC_SESSION_TOKEN_PREFIX,
  createCachedLocalJwkSet,
  createProbeChallenge,
  fromBase64Url,
  isPqcSealedSessionToken,
  isPqcSigningAlg,
  isSupportedSigningAlg,
  sealEdgeSessionToken,
  signProbeResponseProof,
  toBase64Url,
  unsealEdgeSessionToken,
  verifyEdgeJwt,
  verifyPass23WebhookSignature,
  verifyProbeChallenge,
  type CachedPqcPublicKey,
  type ClassicalSigningAlg,
  type CreateProbeChallengeOptions,
  type JWK,
  type JSONWebKeySet,
  type JoseLocalJWKSet,
  type LocalJwkResolver,
  type PqcSigningAlg,
  type ProbeChallengeResult,
  type SignProbeResponseProofInput,
  type SupportedSigningAlg,
  type VerifyEdgeJwtErrorCode,
  type VerifyEdgeJwtOptions,
  type VerifyEdgeJwtResult,
  type VerifyPass23WebhookSignatureOptions,
  type VerifyPass23WebhookSignatureResult,
  type VerifyProbeChallengeResult,
} from './crypto.js';
export {
  KYC_STRENGTH_RANK,
  buildProtectedRouteMatchPaths,
  canonicalizePathname,
  compileIpAllowlist,
  compilePathMatcher,
  compileRouteMatcher,
  hasSuspiciousRawPathSyntax,
  inferClaimKycStrength,
  isInteractiveIdentityLane,
  isIpInAllowlist,
  isLiteIdentityLane,
  matchGlobPattern,
  matchesBypassPath,
  mergeProtectedRouteRules,
  normalizeHostname,
  normalizeKycStrength,
  normalizeUncollapsedPathname,
  resolveSdkBiometricAndCountryPolicy,
  stripTrailingChar,
  sanitizeRelativeNextPath,
  satisfiesIdentityStrength,
  type CompiledIpAllowlist,
  type CompiledPathMatcher,
  type CompiledRouteMatcher,
  type NormalizedSdkBiometricPolicy,
} from './route-matcher.js';
export {
  DEFAULT_GEO_CACHE_MAX_ENTRIES,
  DEFAULT_GEO_CACHE_TTL_MS,
  DEFAULT_GEO_LOOKUP_TIMEOUT_MS,
  EdgeGeoLruCache,
  normalizeIpToGeoPrefix,
  resolveTrustedClientIp,
  type EdgeGeoCacheEntry,
  type NormalizedClientIp,
  type TrustedGeoProvider,
} from './geo-ip.js';
export {
  parseSdkPolicySnapshot,
  type GatePolicy,
  type HttpMethod,
  type IdentityLane,
  type KycStrength,
  type Pass23EdgeJwtClaims,
  type ProtectedRouteRule,
  type RecordsMatchStatus,
  type RouteStrategy,
  type SdkGeoLookupResponse,
  type SdkPolicySnapshot,
  type SdkVerificationLane,
  type SdkVerifyTokenResponse,
  type TenantMode,
  type TenantStatus,
  type UnauthAction,
} from './types.js';
export {
  buildPass23LoginUrl,
  clearPass23LoginJwksCache,
  createPass23LoginRequest,
  exchangePass23LoginCode,
  fetchPass23LoginUserInfo,
  generatePass23PkcePair,
  isPass23KycVerifiedClaims,
  satisfiesPass23LoginStepUp,
  verifyPass23LoginIdToken,
  type BuildPass23LoginUrlOptions,
  type CreatePass23LoginRequestOptions,
  type ExchangePass23LoginCodeOptions,
  type FetchPass23LoginUserInfoOptions,
  type Pass23LoginClaims,
  type Pass23LoginRequest,
  type Pass23LoginStepUpOptions,
  type Pass23LoginTokenResult,
  type Pass23LoginUserInfo,
  type Pass23PkcePair,
  type Pass23SocialProvider,
  type VerifyPass23LoginIdTokenOptions,
} from './login.js';
export {
  DEFAULT_IDENTITY_API_ORIGIN,
  cancelIdentitySession,
  createCustomerOrgSsoSetupLink,
  createIdentitySession,
  createPlatformCustomerOrg,
  getIdentitySession,
  getPlatformCustomerOrg,
  listIdentitySessions,
  listPlatformCustomerOrgs,
  redactIdentitySession,
  rotateCustomerOrgScimToken,
  updatePlatformCustomerOrg,
  updatePlatformWebhookUrl,
  verify23PassWebhookSignature,
  type CancelIdentitySessionOptions,
  type CreateCustomerOrgSsoSetupLinkOptions,
  type CreateIdentitySessionOptions,
  type CreatePlatformCustomerOrgOptions,
  type CreatePlatformCustomerOrgResponse,
  type CustomerOrgSsoSetupLinkResponse,
  type GetIdentitySessionOptions,
  type GetPlatformCustomerOrgOptions,
  type IdentityApiCallOptions,
  type ListIdentitySessionsOptions,
  type ListIdentitySessionsResponse,
  type ListPlatformCustomerOrgsOptions,
  type ListPlatformCustomerOrgsResponse,
  type Pass23IdentityDocumentType,
  type Pass23IdentityDvsConsent,
  type Pass23IdentitySession,
  type Pass23IdentitySessionOptions,
  type Pass23IdentitySessionStatus,
  type Pass23IdentitySessionType,
  type Pass23IdentityVerificationReport,
  type Pass23OrgVerificationTier,
  type Pass23PlatformCustomerOrg,
  type Pass23SsoAssurancePolicy,
  type PlatformCustomerOrgResponse,
  type RedactIdentitySessionOptions,
  type RotateCustomerOrgScimTokenOptions,
  type RotateCustomerOrgScimTokenResponse,
  type UpdatePlatformCustomerOrgOptions,
  type UpdatePlatformWebhookUrlOptions,
  type UpdatePlatformWebhookUrlResponse,
  type Verify23PassWebhookSignatureInput,
  type Verify23PassWebhookSignatureResult,
} from './identity.js';

export interface Pass23FallbackPolicy {
  hostname: string;
  mode?: TenantMode;
  route_strategy?: RouteStrategy;
  protected_routes?: ProtectedRouteRule[];
  gate_policy?: GatePolicy;
  min_identity_strength?: KycStrength;
  require_hardware_key?: boolean;
  require_medicare?: boolean;
  allow_biometric?: boolean;
  biometric_only?: boolean;
  /** Optional site-level accepted ID/document ISO-2 country filter (`['AU']`, `['*']`, etc.). */
  allowed_countries?: string[];
  /** Optional site-level allowed physical/IP location ISO-2 country filter (`['*']` default, `['AU']`, etc.). */
  allowed_physical_countries?: string[];
  /** Optional site-level restrictive IP/CIDR range filter (`['*']` default, or explicit IPv4/IPv6 CIDR list). */
  allowed_ip_ranges?: string[];
  /** Optional site-level default minimum age (`1..120`, or `null` when disabled). */
  min_age?: number | null;
  /** When true, Lite (SMS/Bank) mode is disabled and age checks strictly require Photo ID (`age:<N>+`). */
  age_require_id?: boolean;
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

export type Pass23LatencyAnomaly = 'none' | 'elevated' | 'high_for_au' | 'non_au_colo';

const AU_CLOUDFLARE_COLOS: ReadonlySet<string> = new Set([
  'SYD', 'MEL', 'BNE', 'PER', 'ADL', 'CBR', 'HBA', 'DRW', 'OOL', 'CNS',
]);
const TRANS_TASMAN_CLOUDFLARE_COLOS: ReadonlySet<string> = new Set(['AKL', 'CHC']);
const AU_GEO_SATELLITE_ASNS: ReadonlySet<number> = new Set([
  38285, 132839, 23974, 133480, 131199, 135262,
]);
const AU_EDGE_TCP_RTT_ELEVATED_MS = 90;
const AU_EDGE_TCP_RTT_HIGH_MS = 140;

function parseBoundedRttMs(raw: unknown): number | null {
  if (raw === null || raw === undefined || raw === '') return null;
  const num = typeof raw === 'number' ? raw : Number(String(raw).trim());
  if (!Number.isFinite(num) || num < 0 || num > 60_000) return null;
  return Math.round(num);
}

function normalizeEdgeColo(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const upper = raw.trim().toUpperCase();
  return /^[A-Z]{3}$/.test(upper) ? upper : null;
}

function evaluateEdgeLatencyAnomaly(input: {
  country: string;
  asn: number | null;
  edgeTcpRttMs: number | null;
  edgeColo: string | null;
}): { latencyAnomaly: Pass23LatencyAnomaly; suspectedStealthVpn: boolean } {
  const isAu = input.country === 'AU';
  const isGeoSat = input.asn !== null && AU_GEO_SATELLITE_ASNS.has(input.asn);
  let anomaly: Pass23LatencyAnomaly = 'none';

  if (isAu) {
    if (input.edgeColo && !AU_CLOUDFLARE_COLOS.has(input.edgeColo)) {
      anomaly = TRANS_TASMAN_CLOUDFLARE_COLOS.has(input.edgeColo) ? 'elevated' : 'non_au_colo';
    }
    if (!isGeoSat && input.edgeTcpRttMs !== null) {
      if (input.edgeTcpRttMs >= AU_EDGE_TCP_RTT_HIGH_MS) {
        if (anomaly !== 'non_au_colo') anomaly = 'high_for_au';
      } else if (input.edgeTcpRttMs >= AU_EDGE_TCP_RTT_ELEVATED_MS && anomaly === 'none') {
        anomaly = 'elevated';
      }
    }
  } else if (
    input.edgeColo &&
    input.edgeTcpRttMs !== null &&
    input.edgeTcpRttMs >= AU_EDGE_TCP_RTT_HIGH_MS
  ) {
    anomaly = 'elevated';
  }

  return {
    latencyAnomaly: anomaly,
    suspectedStealthVpn:
      isAu && !isGeoSat && (anomaly === 'non_au_colo' || anomaly === 'high_for_au'),
  };
}

export interface CloudflareRequestCf {
  country?: string;
  asn?: number | string;
  verifiedBotCategory?: string;
  clientTcpRtt?: number;
  colo?: string;
}

export interface CloudflareIncomingRequest extends Request {
  readonly cf?: CloudflareRequestCf | Record<string, unknown>;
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
  /**
   * Authoritative TCP socket peer IP (e.g. Express `req.socket.remoteAddress`, ASGI `scope.client[0]`).
   * Used by 23Pass Edge `/api/v1/geo` and `ip_allowlist` to prevent client-spoofed IP headers on
   * unpinned origins.
   */
  peerIp?: string;
  /**
   * Optional raw, pre-WHATWG-URL-normalized wire pathname (e.g. Express `req.originalUrl` path
   * or reverse-proxy `X-Forwarded-Uri` path) so encoded dot-segments like `%2e%2e` collapsed by
   * `new Request()`/`new URL()` are still inspected for `protect_listed` matching & `bypass_paths` refusal.
   */
  rawPathname?: string;
  /**
   * Optional additional HTTP method override verbs (e.g. `?_method=DELETE` forwarded by a proxy
   * or sidecar) evaluated additively alongside wire method and `X-HTTP-Method-Override` headers (MED-13).
   */
  additionalMethods?: readonly string[];
}

export interface Pass23MiddlewareConfig {
  /** Publishable Site Key (`pk_live_...`). */
  siteKey: string;
  /** Secret Key (`sk_live_...`) — kept strictly server-side in environment variables. */
  secretKey: string;
  /** 23Pass verification origin (default `https://auth.23pass.com`). */
  authOrigin?: string;
  /** Optional local secret for sealing the AES-256-GCM session cookie (defaults to `secretKey`). */
  cookieSecret?: string;
  /** Override trusted-device cookie lifetime in days (0–90; 0 = non-persistent action-only browser session cookie; defaults to Dashboard setting, usually 30). */
  sessionDays?: number;
  /** Cryptographic lifetime in seconds (60–3600, default 900 = 15 min) for action-only sessions when `session_ttl_days = 0`. */
  actionSessionTtlSeconds?: number;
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
  /** Explicitly opt in to `X-23Pass-Dev-*` test headers (defaults to `allowInsecureLocalCookie === true`). */
  allowDevHeaders?: boolean;
  /** Trust `X-Forwarded-Host` and `X-Forwarded-Proto` when running behind a reverse proxy. */
  trustForwardedHost?: boolean;
  /**
   * Explicitly opt in to reading `X-Forwarded-For` / `X-Real-IP` on unpinned origins (`auto`,
   * `edge`, `none`) when no TCP socket `peerIp` is available (e.g. serverless Fetch runtimes
   * behind a trusted proxy). Defaults to `false` (fail-closed against spoofed IP headers).
   */
  trustForwardedHeadersWithoutPeerIp?: boolean;
  /**
   * Number of trusted reverse proxies appending to `X-Forwarded-For` (default `1`, clamped `1..10`).
   * Selects the exact trusted hop from the right without walking leftward past private/CGNAT hops.
   */
  trustedProxyHops?: number;
  /**
   * Require a valid HMAC-signed `__Host-23pass_cb_state` cookie on browser `/__23pass/callback`
   * cookie issuance (Login CSRF defense). Defaults to `true` (break-glass passes and same-origin
   * `application/json` callbacks remain supported). Set `false` only for legacy stateless flows.
   */
  requireCallbackState?: boolean;
  /**
   * Pin which upstream CDN/platform geo headers are trusted:
   * - `'auto'` (default): trusts native `request.cf` on Cloudflare Workers; on non-Worker servers
   *   with a live `geo_token` and public client IP, verifies country + ASN via cached 23Pass Edge
   *   `POST /api/v1/geo` (defeating forged `CF-IPCountry: AU` headers); fails closed on header conflicts.
   * - `'edge'`: ignores all client/CDN geo headers and resolves country + ASN exclusively via
   *   cached 23Pass Edge `POST /api/v1/geo` (ideal for Railway, Render, Fly.io, EC2, bare VPS).
   * - `'cloudflare' | 'vercel' | 'cloudfront' | 'gcp'`: trusts that CDN's country header and
   *   automatically enriches missing AU VPN ASNs via cached `POST /api/v1/geo` when `block_au_vpns` is on.
   * - `'none'`: ignores all geo headers and skips edge geo lookups.
   */
  trustedGeoProvider?: TrustedGeoProvider;
  /**
   * Explicitly opt in to trusting `X-23Pass-CF-*` edge headers (`X-23Pass-CF-Country`,
   * `X-23Pass-CF-ASN`, `X-23Pass-CF-AU-VPN`, `X-23Pass-CF-TCP-RTT`, `X-23Pass-CF-Colo`).
   * Standard orange-cloud Cloudflare passes client-supplied `X-23Pass-CF-*` headers straight
   * through, so this defaults to `false` (MED-04). Enable ONLY when this origin sits strictly
   * behind an authenticated 23Pass Cloudflare Worker hop that strips and re-injects them.
   * Native Cloudflare Workers `request.cf` metadata is always trusted automatically.
   */
  trust23PassWorkerHeaders?: boolean;
  /** Enable/disable cached Cloudflare-edge `POST /api/v1/geo` lookups (default `true` when policy includes `geo_token`). */
  geoLookup?: boolean;
  /**
   * When `true` (and `failOpen` is `false`), pinned CDN deployments (`cloudflare`, `vercel`,
   * `cloudfront`, `gcp`) fail closed to `geo_unverified` if `block_au_vpns` is enabled, no ASN
   * header is present, and `POST /api/v1/geo` is unreachable. Defaults to `false` so a transient
   * edge geo lookup error never prompts residential Australian visitors on external CDNs.
   */
  failClosedOnGeoLookupError?: boolean;
  /** Timeout in ms for `POST /api/v1/geo` edge lookups (default `800`). */
  geoLookupTimeoutMs?: number;
  /** Local LRU cache TTL in ms for `/24` & `/48` edge geo results (default 15 minutes). */
  geoCacheTtlMs?: number;
  /** Maximum cached `/24` & `/48` subnet entries in memory (default `4096`). */
  geoCacheMaxEntries?: number;
  /**
   * Require NIST FIPS 204 post-quantum ML-DSA signatures when verifying Edge JWTs locally.
   * Defaults to `true` whenever the synced JWKS contains any ML-DSA key (preventing classical
   * algorithm downgrade); set `true` explicitly to fail closed even if a JWKS omits PQC keys.
   */
  requirePqc?: boolean;
  /** Optional pluggable replay store (e.g. Redis / Cloudflare KV) for multi-instance callback JTI anti-replay. */
  replayStore?: Pass23ReplayStore;
  /**
   * Enable non-blocking batched Route Guard metrics reporting to `POST /api/v1/metrics`
   * (defaults to `true` when `localOnly` is not set and `secretKey` is provided).
   * Only sends aggregate counts keyed by matched policy `route_pattern` and 2-letter country
   * (never raw URLs, IPs, or PII). Strictly fail-silent and never blocks requests.
   */
  reportMetrics?: boolean;
  /** Minimum interval in ms between automatic background metrics flushes (default `15_000`). */
  metricsFlushIntervalMs?: number;
  /** Flush buffered metrics once this many protected-route events accumulate (default `25`). */
  metricsFlushThreshold?: number;
  /** HTTP timeout in ms for background `POST /api/v1/metrics` flushes (default `2_500`). */
  metricsFetchTimeoutMs?: number;
  /** Optional custom fetch implementation (handy for testing). */
  fetchImpl?: typeof fetch;
}

export interface Pass23ReplayStore {
  /** Atomically records `jti` until `expUnixSec` and returns `true` only on first consumption. */
  consumeOnce(jti: string, expUnixSec: number): Promise<boolean> | boolean;
}

export interface Pass23RequestContext {
  verified: boolean;
  decision:
    | 'unmatched_passthrough'
    | 'bypass_path'
    | 'ip_allowlist'
    | 'verified_bot'
    | 'verified_cookie'
    | 'verified_token'
    | 'break_glass_id'
    | 'break_glass_unverified'
    | 'domestic_fastpath'
    | 'monitor_would_gate'
    | 'fail_open';
  country: string;
  asn: number | null;
  route: string;
  lane?: string;
  strength?: KycStrength;
  hardwareKeyVerified?: boolean;
  scopes?: string[];
  userId?: string;
  breakGlassCode?: string;
  botCategory?: string;
  /** Cloudflare kernel-measured client-to-edge TCP RTT in ms (absent on HTTP/3 QUIC). */
  edgeTcpRttMs?: number | null;
  /** 3-letter IATA airport code of the Cloudflare edge PoP (e.g. `SYD`, `MEL`, `LHR`). */
  edgeColo?: string | null;
  /** Coarse edge latency anomaly classification (`none` | `elevated` | `high_for_au` | `non_au_colo`). */
  latencyAnomaly?: Pass23LatencyAnomaly;
  /** True when an AU-geolocated connection exhibited non-AU PoP routing or offshore-range edge RTT. */
  suspectedStealthVpn?: boolean;
  failOpenState?: 'standby' | 'triggered';
  failOpenReason?: string;
}

export type Pass23EvaluationOutcome =
  | { action: 'allow'; context: Pass23RequestContext; clearCookies?: string[] }
  | { action: 'respond'; response: Response; context?: Pass23RequestContext };

export interface VerifyPass23TokenInput {
  token: string;
  secretKey: string;
  authOrigin?: string;
  ip?: string;
  expectedHostname?: string;
  expectedTokenUse?: 'sdk_action' | 'callback';
  requiredStrength?: KycStrength;
  requireHardwareKey?: boolean;
  requiredScopes?: string[];
  pathname?: string;
  method?: string;
  /**
   * Optional explicit fail-open override when `POST /api/v1/verify` is unreachable
   * (network error, timeout, or 5xx). When omitted, automatically follows the site's
   * live Dashboard `fail_open` setting synced from previous `/api/v1/verify` responses
   * (default `true` during Monitor Mode onboarding, switching to `false` on Enforce).
   * Never bypasses explicit rejections while 23Pass is reachable.
   */
  failOpen?: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface CompiledPolicyState {
  snapshot: SdkPolicySnapshot;
  routeMatcher: ReturnType<typeof compileRouteMatcher>;
  bypassMatcher: CompiledPathMatcher;
  ipAllowlist: CompiledIpAllowlist;
  allowedIpRanges: CompiledIpAllowlist | null;
  jwkResolver: LocalJwkResolver | null;
  auVpnAsns: Set<number>;
  allowedBotCategories: Set<string>;
  revokedUsers: Map<string, number>;
  etag: string | null;
  fetchedAtMs: number;
}

export interface Pass23PolicyStatus {
  synced: boolean;
  hostname: string | null;
  mode: TenantMode | null;
  status: string | null;
  etag: string | null;
  protectedRoutesCount: number;
  fetchedAt: string | null;
}

function normalizeOrigin(raw?: string): string {
  return validateOutboundOrigin(raw || PASS23_DEFAULT_AUTH_ORIGIN, '23Pass authOrigin');
}

function normalizeOriginHeader(rawOrigin: string | null): string | null {
  if (!rawOrigin) return null;
  const trimmed = rawOrigin.trim();
  if (!trimmed || trimmed.toLowerCase() === 'null') return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.pathname !== '/' || parsed.search || parsed.hash) return null;
    const normHost = normalizeHostname(parsed.host);
    if (!normHost) return null;
    return `${parsed.protocol}//${normHost}`;
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (key && !map.has(key)) {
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

function extractHeaderSessionToken(headers: Headers): { token: string; source: 'x-23pass-token' | 'bearer' } | null {
  const direct = (headers.get(PASS23_HEADERS.TOKEN) ?? '').trim();
  if (direct) {
    return { token: direct, source: 'x-23pass-token' };
  }
  const auth = (headers.get('Authorization') ?? '').trim();
  if (auth.toLowerCase().startsWith('bearer ')) {
    const candidate = auth.slice(7).trim();
    if (candidate.startsWith('v2pqc.') || candidate.split('.').length === 3) {
      return { token: candidate, source: 'bearer' };
    }
  }
  return null;
}

function wantsJsonTokenCallbackResponse(
  headers: Headers,
  bodyMode?: string,
): boolean {
  if (bodyMode === 'token' || bodyMode === 'header') return true;
  const tokenModeHeader = (headers.get(PASS23_HEADERS.TOKEN_MODE) ?? '').trim().toLowerCase();
  if (tokenModeHeader === 'header' || tokenModeHeader === 'token' || tokenModeHeader === 'json') {
    return true;
  }
  const accept = (headers.get('Accept') ?? '').toLowerCase();
  return accept.includes('application/json') && !accept.includes('text/html');
}

function isBrowserNavigationRequest(headers: Headers, method: string): boolean {
  if (method !== 'GET' && method !== 'HEAD') return false;
  const secFetchMode = (headers.get('Sec-Fetch-Mode') ?? '').toLowerCase();
  if (secFetchMode === 'navigate') return true;
  const accept = (headers.get('Accept') ?? '').toLowerCase();
  return accept.includes('text/html');
}

function parsePositiveInt(raw: unknown): number | null {
  if (typeof raw === 'number') {
    return Number.isInteger(raw) && raw > 0 ? raw : null;
  }
  if (typeof raw === 'string') {
    const parsed = Number.parseInt(raw.trim(), 10);
    return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
  }
  return null;
}

const VALID_HOST_HEADER_REGEX =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?$/;

function isSafeHostHeader(host: string): boolean {
  if (!host || host.length > 255) return false;
  if (/[\s/\\?#@\x00-\x1f\x7f]/.test(host)) return false;
  const match = VALID_HOST_HEADER_REGEX.exec(host);
  if (!match) return false;
  if (match[1] !== undefined) {
    const port = Number.parseInt(match[1], 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  }
  return true;
}

function pickRightmostForwardedValue(raw: string | null): string {
  if (!raw) return '';
  const parts = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1]! : '';
}

function resolveEffectiveRequestUrl(
  request: Request,
  policyHostname: string | null,
  trustForwardedHost: boolean,
): URL {
  const url = new URL(request.url);
  const rawForwardedHost = pickRightmostForwardedValue(request.headers.get('X-Forwarded-Host'));
  const rawForwardedProto = pickRightmostForwardedValue(
    request.headers.get('X-Forwarded-Proto'),
  ).toLowerCase();
  const isPolicyNonLocal = Boolean(policyHostname && !isLocalHostname(policyHostname));

  let trustedHostApplied = false;
  if (rawForwardedHost && isSafeHostHeader(rawForwardedHost)) {
    if (trustForwardedHost) {
      // Never allow forwarded headers to downgrade a non-local production tenant to localhost
      // or redirect to a completely unrelated host when a canonical non-local policyHostname is known.
      const normFwd = normalizeHostname(rawForwardedHost);
      const normPolicy = policyHostname ? normalizeHostname(policyHostname) : '';
      const matchesPolicyOrSubdomain =
        !isPolicyNonLocal ||
        normFwd === normPolicy ||
        normFwd.replace(/^www\./, '') === normPolicy.replace(/^www\./, '') ||
        normFwd.endsWith(`.${normPolicy}`);
      if ((!isPolicyNonLocal || !isLocalHostname(rawForwardedHost)) && matchesPolicyOrSubdomain) {
        url.host = rawForwardedHost;
        trustedHostApplied = true;
      }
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
    if (trustForwardedHost) {
      // MED-09 (Internal Pentest #6): Never downgrade a non-local HTTPS request to HTTP.
      if (!(url.protocol === 'https:' && rawForwardedProto === 'http' && !isLocalHostname(url.host))) {
        url.protocol = `${rawForwardedProto}:`;
      }
    } else if (
      rawForwardedProto === 'https' &&
      url.protocol === 'http:' &&
      (trustedHostApplied || !isLocalHostname(url.host))
    ) {
      // MED-09 (Internal Pentest #6): When trustForwardedHost === false, allow http -> https
      // TLS-termination upgrades only; never let untrusted X-Forwarded-Proto: http downgrade https.
      url.protocol = 'https:';
    }
  }

  return url;
}

function isInteractiveSessionLane(
  lane: string | undefined,
): lane is
  | 'default_id_sms'
  | 'default_id_bank'
  | 'default_id_biometric'
  | 'lite_sms'
  | 'lite_bank'
  | 'strong_id_sms_bank' {
  return isInteractiveIdentityLane(lane);
}

function isBreakGlassSessionLane(
  lane: string | undefined,
): lane is 'break_glass_id' | 'break_glass_unverified' {
  return lane === 'break_glass_id' || lane === 'break_glass_unverified';
}

function readValidIsoCountry(raw: string | null | undefined): string | null {
  const normalized = (raw ?? '').trim().toUpperCase();
  // HIGH-06: Preserve Cloudflare Tor sentinel `'T1'` so Tor replay triggers geo-jump revocation.
  return /^(?:[A-Z]{2}|T1)$/.test(normalized) ? normalized : null;
}

function extractClientGeo(
  request: CloudflareIncomingRequest,
  allowDevHeaders: boolean,
  trustedGeoProvider: TrustedGeoProvider = 'auto',
  peerIp?: string,
  trustForwardedWithoutPeerIp = false,
  trust23PassWorkerHeaders = false,
  trustedProxyHops = 1,
): {
  country: string;
  asn: number | null;
  asns: number[];
  geoConflict: boolean;
  clientIp: string | null;
  clientIpInfo: NormalizedClientIp | null;
  verifiedBotCategory: string | null;
  hasNativeCf: boolean;
  usedDevHeader: boolean;
  edgeHeaderAuVpn: boolean;
  edgeTcpRttMs: number | null;
  edgeColo: string | null;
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
  const usedDevHeader = Boolean(devCountry);
  const hasNativeCf = Boolean(nativeCfCountry);

  if (devCountry) {
    country = devCountry;
  } else if (trustedGeoProvider === 'none' || trustedGeoProvider === 'edge') {
    country = 'XX';
  } else if (nativeCfCountry) {
    country = nativeCfCountry;
  } else {
    const candidateHeaderNames: readonly string[] =
      trustedGeoProvider === 'cloudflare'
        ? trust23PassWorkerHeaders
          ? ['CF-IPCountry', PASS23_HEADERS.CF_COUNTRY]
          : ['CF-IPCountry']
        : trustedGeoProvider === 'vercel'
          ? ['X-Vercel-IP-Country']
          : trustedGeoProvider === 'cloudfront'
            ? ['CloudFront-Viewer-Country']
            : trustedGeoProvider === 'gcp'
              ? ['X-Client-Geo-Country', 'X-AppEngine-Country']
              : [
                  'CF-IPCountry',
                  ...(trust23PassWorkerHeaders ? [PASS23_HEADERS.CF_COUNTRY] : []),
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
  } else if (trustedGeoProvider === 'none' || trustedGeoProvider === 'edge') {
    // Untrusted headers ignored
  } else if (nativeCfAsn !== null) {
    pushAsn(nativeCfAsn);
  } else if (trustedGeoProvider === 'cloudflare') {
    // MED-04: Standard orange-cloud Cloudflare passes client-supplied X-23Pass-CF-ASN straight through;
    // only trust it when explicitly deployed behind an authenticated 23Pass Worker hop.
    if (trust23PassWorkerHeaders) {
      pushAsn(parsePositiveInt(headers.get(PASS23_HEADERS.CF_ASN)));
    }
  } else if (
    trustedGeoProvider === 'vercel' ||
    trustedGeoProvider === 'cloudfront' ||
    trustedGeoProvider === 'gcp'
  ) {
    pushAsn(parsePositiveInt(headers.get('X-Client-ASN')));
  } else {
    if (trust23PassWorkerHeaders) {
      pushAsn(parsePositiveInt(headers.get(PASS23_HEADERS.CF_ASN)));
    }
    pushAsn(parsePositiveInt(headers.get('X-Client-ASN')));
  }
  const asn = asns[0] ?? null;

  const devBotCategory = allowDevHeaders
    ? (headers.get(PASS23_HEADERS.DEV_BOT_CATEGORY) ?? '').trim()
    : '';
  const cfBotCategory =
    typeof cf?.verifiedBotCategory === 'string' ? cf.verifiedBotCategory.trim() : '';
  const verifiedBotCategory = devBotCategory || cfBotCategory || null;

  const clientIpInfo = resolveTrustedClientIp(
    headers,
    peerIp,
    trustedGeoProvider,
    hasNativeCf,
    trustForwardedWithoutPeerIp,
    trustedProxyHops,
  );
  const clientIp = clientIpInfo?.normalizedIp ?? null;
  const usedAnyDevHeader = usedDevHeader || devAsn !== null;
  const edgeHeaderAuVpn =
    !usedAnyDevHeader &&
    trust23PassWorkerHeaders &&
    (trustedGeoProvider === 'cloudflare' || trustedGeoProvider === 'auto') &&
    (headers.get(PASS23_HEADERS.CF_AU_VPN) ?? '').trim() === '1';

  const devTcpRtt = allowDevHeaders
    ? parseBoundedRttMs(headers.get(PASS23_HEADERS.DEV_TCP_RTT))
    : null;
  const nativeCfTcpRtt =
    trustedGeoProvider === 'auto' || trustedGeoProvider === 'cloudflare'
      ? parseBoundedRttMs(cf?.clientTcpRtt)
      : null;
  const headerCfTcpRtt =
    trust23PassWorkerHeaders &&
    (trustedGeoProvider === 'cloudflare' || trustedGeoProvider === 'auto')
      ? parseBoundedRttMs(headers.get(PASS23_HEADERS.CF_TCP_RTT))
      : null;
  const edgeTcpRttMs = devTcpRtt ?? nativeCfTcpRtt ?? headerCfTcpRtt;

  const devColo = allowDevHeaders ? normalizeEdgeColo(headers.get(PASS23_HEADERS.DEV_COLO)) : null;
  const nativeCfColo =
    trustedGeoProvider === 'auto' || trustedGeoProvider === 'cloudflare'
      ? normalizeEdgeColo(cf?.colo)
      : null;
  const headerCfColo =
    trust23PassWorkerHeaders &&
    (trustedGeoProvider === 'cloudflare' || trustedGeoProvider === 'auto')
      ? normalizeEdgeColo(headers.get(PASS23_HEADERS.CF_COLO))
      : null;
  const edgeColo = devColo ?? nativeCfColo ?? headerCfColo;

  return {
    country,
    asn,
    asns,
    geoConflict,
    clientIp,
    clientIpInfo,
    verifiedBotCategory,
    hasNativeCf,
    usedDevHeader: usedAnyDevHeader,
    edgeHeaderAuVpn,
    edgeTcpRttMs,
    edgeColo,
  };
}

function buildSnapshotFromFallback(
  siteKey: string,
  authOrigin: string,
  fallback: Pass23FallbackPolicy,
): SdkPolicySnapshot {
  const validMinAge =
    typeof fallback.min_age === 'number' &&
    Number.isInteger(fallback.min_age) &&
    fallback.min_age >= 1 &&
    fallback.min_age <= 120
      ? fallback.min_age
      : null;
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
    ...(fallback.require_hardware_key ? { require_hardware_key: true } : {}),
    ...(fallback.require_medicare !== undefined
      ? { require_medicare: Boolean(fallback.require_medicare) }
      : {}),
    ...(fallback.allow_biometric !== undefined
      ? { allow_biometric: Boolean(fallback.allow_biometric) }
      : {}),
    ...(fallback.biometric_only !== undefined
      ? { biometric_only: Boolean(fallback.biometric_only) }
      : {}),
    ...(Array.isArray(fallback.allowed_countries)
      ? { allowed_countries: fallback.allowed_countries }
      : {}),
    ...(Array.isArray(fallback.allowed_physical_countries)
      ? { allowed_physical_countries: fallback.allowed_physical_countries }
      : {}),
    ...(Array.isArray(fallback.allowed_ip_ranges)
      ? { allowed_ip_ranges: fallback.allowed_ip_ranges }
      : {}),
    ...(validMinAge !== null ? { min_age: validMinAge } : {}),
    ...(fallback.age_require_id ? { age_require_id: true } : {}),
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

const EDGE_AGE_SCOPE_RE = /^age:([1-9]\d{0,2})\+$/;
const EDGE_DECLARED_AGE_SCOPE_RE = /^age_declared:([1-9]\d{0,2})\+$/;

function parseEdgeAgeScope(scope: string): number | null {
  const m = EDGE_AGE_SCOPE_RE.exec(scope.trim());
  if (!m) return null;
  const age = Number.parseInt(m[1]!, 10);
  return Number.isInteger(age) && age >= 1 && age <= 120 ? age : null;
}

function parseEdgeDeclaredAgeScope(scope: string): number | null {
  const m = EDGE_DECLARED_AGE_SCOPE_RE.exec(scope.trim());
  if (!m) return null;
  const age = Number.parseInt(m[1]!, 10);
  return Number.isInteger(age) && age >= 1 && age <= 120 ? age : null;
}

function getMaxEdgeAgeScope(scopes: readonly string[]): number | null {
  let maxAge: number | null = null;
  for (const s of scopes) {
    const parsed = parseEdgeAgeScope(s);
    if (parsed !== null && (maxAge === null || parsed > maxAge)) {
      maxAge = parsed;
    }
  }
  return maxAge;
}

function getMaxEdgeDeclaredAgeScope(scopes: readonly string[]): number | null {
  let maxAge: number | null = null;
  for (const s of scopes) {
    const parsed = parseEdgeAgeScope(s) ?? parseEdgeDeclaredAgeScope(s);
    if (parsed !== null && (maxAge === null || parsed > maxAge)) {
      maxAge = parsed;
    }
  }
  return maxAge;
}

function resolveEffectiveEdgeRequiredScopes(
  siteMinAge: number | null | undefined,
  matchedRule: ProtectedRouteRule | null,
  ageRequireId: boolean,
  baseStrength: KycStrength,
): { requiredScopes: string[]; requiredMinAge: number | null } {
  const nonAgeScopes: string[] = [];
  let explicitVerifiedRuleAge: number | null = null;
  let explicitDeclaredRuleAge: number | null = null;
  for (const raw of matchedRule?.required_scopes ?? []) {
    if (typeof raw !== 'string') continue;
    const clean = raw.trim();
    if (!clean) continue;
    const parsedVerified = parseEdgeAgeScope(clean);
    if (parsedVerified !== null) {
      if (explicitVerifiedRuleAge === null || parsedVerified > explicitVerifiedRuleAge) {
        explicitVerifiedRuleAge = parsedVerified;
      }
      continue;
    }
    const parsedDeclared = parseEdgeDeclaredAgeScope(clean);
    if (parsedDeclared !== null) {
      if (explicitDeclaredRuleAge === null || parsedDeclared > explicitDeclaredRuleAge) {
        explicitDeclaredRuleAge = parsedDeclared;
      }
      continue;
    }
    if (!nonAgeScopes.includes(clean)) {
      nonAgeScopes.push(clean);
    }
  }

  const explicitAnyRuleAge =
    explicitVerifiedRuleAge !== null && explicitDeclaredRuleAge !== null
      ? Math.max(explicitVerifiedRuleAge, explicitDeclaredRuleAge)
      : (explicitVerifiedRuleAge ?? explicitDeclaredRuleAge);

  let effectiveMinAge: number | null = null;
  if (
    typeof matchedRule?.min_age === 'number' &&
    Number.isInteger(matchedRule.min_age) &&
    matchedRule.min_age >= 1 &&
    matchedRule.min_age <= 120
  ) {
    effectiveMinAge =
      explicitAnyRuleAge !== null
        ? Math.max(matchedRule.min_age, explicitAnyRuleAge)
        : matchedRule.min_age;
  } else if (matchedRule?.min_age === null) {
    effectiveMinAge = explicitAnyRuleAge;
  } else if (explicitAnyRuleAge !== null) {
    effectiveMinAge = explicitAnyRuleAge;
  } else if (
    typeof siteMinAge === 'number' &&
    Number.isInteger(siteMinAge) &&
    siteMinAge >= 1 &&
    siteMinAge <= 120
  ) {
    effectiveMinAge = siteMinAge;
  }

  const requiredScopes = [...nonAgeScopes];
  if (effectiveMinAge !== null) {
    const useDeclaredAge =
      !ageRequireId && baseStrength === 'lite' && explicitVerifiedRuleAge === null;
    requiredScopes.push(
      useDeclaredAge ? `age_declared:${effectiveMinAge}+` : `age:${effectiveMinAge}+`,
    );
  }
  return { requiredScopes, requiredMinAge: effectiveMinAge };
}

function findMissingEdgeScopes(
  grantedScopes: readonly string[],
  requiredScopes: readonly string[],
): string[] {
  if (requiredScopes.length === 0) return [];
  const grantedSet = new Set(grantedScopes.map((s) => s.trim()));
  const maxGrantedAge = getMaxEdgeAgeScope(grantedScopes);
  const maxDeclaredAge = getMaxEdgeDeclaredAgeScope(grantedScopes);
  const missing: string[] = [];
  for (const req of requiredScopes) {
    const reqVerifiedAge = parseEdgeAgeScope(req);
    const reqDeclaredAge = reqVerifiedAge === null ? parseEdgeDeclaredAgeScope(req) : null;
    const ok =
      reqVerifiedAge !== null
        ? maxGrantedAge !== null && maxGrantedAge >= reqVerifiedAge
        : reqDeclaredAge !== null
          ? maxDeclaredAge !== null && maxDeclaredAge >= reqDeclaredAge
          : req === 'verified_human'
            ? grantedSet.has('verified_human') || grantedSet.has('au_human')
            : req === 'country:AU'
              ? grantedSet.has('country:AU') || grantedSet.has('au_human')
              : req === 'au_human'
                ? grantedSet.has('au_human') ||
                  (grantedSet.has('verified_human') && grantedSet.has('country:AU'))
                : grantedSet.has(req);
    if (!ok && !missing.includes(req)) {
      missing.push(req);
    }
  }
  return missing;
}

function compilePolicy(snapshot: SdkPolicySnapshot, etag: string | null): CompiledPolicyState {
  const jwkKeys = snapshot.jwks?.keys ?? [];
  const jwkResolver =
    jwkKeys.length > 0 ? createCachedLocalJwkSet(snapshot.jwks as JSONWebKeySet) : null;
  const revokedUsers = new Map<string, number>();
  if (snapshot.revoked_users) {
    for (const [uid, ts] of Object.entries(snapshot.revoked_users)) {
      if (uid && typeof ts === 'number' && Number.isFinite(ts) && ts > 0) {
        revokedUsers.set(uid, Math.floor(ts));
      }
    }
  }
  const siteAllowedIpRanges = Array.isArray(snapshot.allowed_ip_ranges)
    ? snapshot.allowed_ip_ranges
    : ['*'];
  const compiledAllowedIpRanges = siteAllowedIpRanges.includes('*')
    ? null
    : compileIpAllowlist(siteAllowedIpRanges);
  return {
    snapshot,
    routeMatcher: compileRouteMatcher(snapshot.protected_routes),
    bypassMatcher: compilePathMatcher(snapshot.bypass_paths),
    ipAllowlist: compileIpAllowlist(snapshot.ip_allowlist),
    allowedIpRanges: compiledAllowedIpRanges,
    jwkResolver,
    auVpnAsns: new Set<number>(snapshot.au_vpn_asns ?? []),
    allowedBotCategories: new Set<string>(
      (snapshot.allowed_bot_categories ?? [])
        .map((c) => c.trim().toLowerCase())
        .filter(Boolean),
    ),
    revokedUsers,
    etag,
    fetchedAtMs: Date.now(),
  };
}

function isClaimsRevokedByPolicy(
  claims: Pass23EdgeJwtClaims,
  policy: CompiledPolicyState,
): boolean {
  if (policy.revokedUsers.size === 0) return false;
  const revokedAt = policy.revokedUsers.get(claims.sub);
  return revokedAt !== undefined && claims.iat <= revokedAt;
}

function buildClearSessionCookieHeaders(cookies: Map<string, string>): string[] {
  const headers: string[] = [];
  if (cookies.has(SESSION_COOKIE_NAME)) {
    headers.push(`${SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure`);
  }
  if (cookies.has(DEV_SESSION_COOKIE_NAME)) {
    headers.push(`${DEV_SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax`);
  }
  return headers;
}

function appendClearCookiesToResponse(response: Response, clearCookies?: string[]): Response {
  if (!clearCookies || clearCookies.length === 0) return response;
  const headers = new Headers(response.headers);
  for (const cookie of clearCookies) {
    headers.append('Set-Cookie', cookie);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

const MAX_CACHED_VERIFY_FAIL_OPEN_KEYS = 32;
const lastKnownVerifyFailOpen = new Map<string, boolean>();

function rememberVerifyFailOpen(cacheKey: string, value: boolean): void {
  if (lastKnownVerifyFailOpen.has(cacheKey)) {
    lastKnownVerifyFailOpen.delete(cacheKey);
  } else if (lastKnownVerifyFailOpen.size >= MAX_CACHED_VERIFY_FAIL_OPEN_KEYS) {
    const oldest = lastKnownVerifyFailOpen.keys().next().value;
    if (oldest !== undefined) lastKnownVerifyFailOpen.delete(oldest);
  }
  lastKnownVerifyFailOpen.set(cacheKey, value);
}

/**
 * Invokes `globalThis.fetch` without binding to a class instance receiver so Cloudflare Workers
 * (`workerd`) never throws `TypeError: Illegal invocation`.
 */
const defaultFetch: typeof fetch = (input, init) => globalThis.fetch(input, init);

/**
 * Action Guard server-side helper: verifies a one-time `23pass_token` submitted by the browser SDK
 * against `POST https://auth.23pass.com/api/v1/verify` with zero local crypto setup.
 */
export async function verifyPass23Token(
  input: VerifyPass23TokenInput,
): Promise<SdkVerifyTokenResponse> {
  const secretKey = (input.secretKey ?? '').trim();
  if (!secretKey) {
    return { valid: false, code: 'missing_secret_key', error: 'Missing 23Pass secret key' };
  }
  const token = (input.token ?? '').trim();
  const authOrigin = normalizeOrigin(input.authOrigin);
  const fetchImpl = input.fetchImpl ?? defaultFetch;
  const timeoutMs = input.timeoutMs ?? 3000;
  const cacheKey = `${authOrigin}:${secretKey}`;
  const effectiveFailOpen =
    input.failOpen !== undefined ? input.failOpen : (lastKnownVerifyFailOpen.get(cacheKey) ?? false);

  const effectiveExpectedTokenUse = input.expectedTokenUse ?? 'sdk_action';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${authOrigin}/api/v1/verify`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Authorization: `Bearer ${secretKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        token,
        ...(input.ip ? { ip: input.ip } : {}),
        ...(input.expectedHostname ? { expected_hostname: input.expectedHostname } : {}),
        ...(effectiveExpectedTokenUse ? { expected_token_use: effectiveExpectedTokenUse } : {}),
        ...(input.requiredStrength ? { required_strength: input.requiredStrength } : {}),
        ...(input.requireHardwareKey ? { require_hardware_key: true } : {}),
        ...(input.requiredScopes && input.requiredScopes.length > 0
          ? { required_scopes: input.requiredScopes }
          : {}),
        ...(input.pathname ? { pathname: input.pathname } : {}),
        ...(input.method ? { method: input.method } : {}),
      }),
      signal: controller.signal,
    });
    if (res.status >= 500) {
      if (effectiveFailOpen) {
        return {
          valid: true,
          fail_open: true,
          kyc_verified: false,
          code: 'fail_open_upstream_error',
          error: `23Pass verify API returned HTTP ${res.status} (fail-open active)`,
        };
      }
      return {
        valid: false,
        code: 'invalid_upstream_response',
        error: `23Pass verify API returned HTTP ${res.status}`,
      };
    }
    const payload = (await res.json().catch(() => null)) as SdkVerifyTokenResponse | null;
    if (!payload) {
      return {
        valid: false,
        code: 'invalid_upstream_response',
        error: `23Pass verify API returned HTTP ${res.status}`,
      };
    }
    if (typeof payload.fail_open === 'boolean') {
      rememberVerifyFailOpen(cacheKey, payload.fail_open);
    }
    return payload;
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Unable to reach 23Pass verify API';
    if (effectiveFailOpen) {
      return {
        valid: true,
        fail_open: true,
        kyc_verified: false,
        code: 'fail_open_network_error',
        error: errMsg,
      };
    }
    return {
      valid: false,
      code: 'network_error',
      error: errMsg,
    };
  } finally {
    clearTimeout(timer);
  }
}

const MAX_CALLBACK_BODY_BYTES = 64 * 1024; // 64 KiB cap on /__23pass/callback POST body
const MAX_LOCAL_CONSUMED_JTIS = 4096;
const PROD_CALLBACK_STATE_COOKIE = '__Host-23pass_cb_state';
const DEV_CALLBACK_STATE_COOKIE = '23pass_cb_state';
const CALLBACK_STATE_TTL_SECONDS = 1800;
const CB_STATE_HASH_RE = /^[A-Za-z0-9_-]{43}$/;
const ALLOWED_OVERRIDE_HTTP_METHODS = new Set<string>([
  'GET',
  'HEAD',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
]);
const METHOD_OVERRIDE_HEADERS = [
  'X-HTTP-Method-Override',
  'X-Method-Override',
  'X-HTTP-Method',
] as const;

function collectEffectiveHttpMethods(
  wireMethod: string,
  headers: Headers,
  additionalMethods?: readonly string[],
): string[] {
  const methods: string[] = [wireMethod.toUpperCase()];
  const addCandidate = (raw: string | null | undefined) => {
    if (!raw) return;
    for (const part of raw.split(',')) {
      const norm = part.trim().toUpperCase();
      if (ALLOWED_OVERRIDE_HTTP_METHODS.has(norm) && !methods.includes(norm)) {
        methods.push(norm);
      }
    }
  };
  for (const hdr of METHOD_OVERRIDE_HEADERS) {
    addCandidate(headers.get(hdr));
  }
  if (additionalMethods) {
    for (const extra of additionalMethods) {
      addCandidate(extra);
    }
  }
  return methods;
}

async function computeCallbackStateHash(nonce: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(nonce));
  return toBase64Url(new Uint8Array(digest));
}

function constantTimeEqualStrings(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function escapeCallbackHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function isCompactJwtSyntax(token: string): boolean {
  return (
    token.length > 0 &&
    token.length <= 16_384 &&
    /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)
  );
}

function isHtmlBrowserCallbackNavigation(headers: Headers): boolean {
  const accept = (headers.get('Accept') ?? '').toLowerCase();
  if (!accept.includes('text/html')) return false;
  const secFetchDest = (headers.get('Sec-Fetch-Dest') ?? '').trim().toLowerCase();
  return secFetchDest === '' || secFetchDest === 'document';
}

function buildSameOriginCallbackRetryResponse(token: string, nextPath: string): Response {
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const nonce = toBase64Url(nonceBytes);
  const escapedToken = escapeCallbackHtml(token);
  const escapedNext = escapeCallbackHtml(nextPath);
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Completing verification…</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;padding:24px}main{max-width:380px;width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,.06)}p{margin:0 0 16px;font-size:14px;color:#475569}button{appearance:none;border:0;border-radius:10px;background:#f38020;color:#fff;font-weight:600;font-size:14px;padding:11px 18px;cursor:pointer}</style></head><body><main><p>Completing your 23Pass verification…</p><form id="p23cb" method="POST" action="${CALLBACK_PATH}"><input type="hidden" name="${CALLBACK_TOKEN_PARAM}" value="${escapedToken}"><input type="hidden" name="${CALLBACK_NEXT_PARAM}" value="${escapedNext}"><input type="hidden" name="cb_retry" value="1"><button type="submit">Continue</button></form></main><script nonce="${nonce}">document.getElementById('p23cb').submit();</script></body></html>`;
  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
    },
  });
}

function buildCallbackStateErrorResponse(params: {
  code: 'missing_callback_state' | 'invalid_callback_state' | 'callback_state_mismatch';
  error: string;
  nextPath: string;
  expectedHost: string;
  isHtmlBrowser: boolean;
  extraHeaders?: string[];
}): Response {
  const headers = new Headers({ 'Cache-Control': 'no-store' });
  if (params.extraHeaders) {
    for (const clr of params.extraHeaders) headers.append('Set-Cookie', clr);
  }
  if (!params.isHtmlBrowser) {
    return Response.json({ error: params.error, code: params.code }, { status: 403, headers });
  }
  const safeHost = escapeCallbackHtml(params.expectedHost);
  const safeNext = escapeCallbackHtml(params.nextPath);
  headers.set('Content-Type', 'text/html; charset=utf-8');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('X-Frame-Options', 'DENY');
  headers.set(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
  );
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Continue to ${safeHost}</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;padding:24px}main{max-width:420px;width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:28px 24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,.06)}h1{margin:0 0 10px;font-size:19px;line-height:1.3}p{margin:0 0 20px;font-size:14px;line-height:1.5;color:#475569}a{display:inline-block;text-decoration:none;border-radius:10px;background:#f38020;color:#fff;font-weight:600;font-size:14px;padding:11px 20px}</style></head><body><main><h1>Continue from ${safeHost}</h1><p>This browser did not have an active verification session for <strong>${safeHost}</strong> (for example, if you verified on another device or your session timed out). Tap below to continue.</p><a href="${safeNext}">Continue to ${safeHost}</a></main></body></html>`;
  return new Response(html, { status: 403, headers });
}

async function readBoundedTextBody(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; status: 413 }> {
  const contentLength = Number.parseInt(request.headers.get('Content-Length') ?? '', 10);
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    return { ok: false, status: 413 };
  }
  if (!request.body) {
    const raw = await request.text().catch(() => '');
    return new TextEncoder().encode(raw).byteLength <= maxBytes
      ? { ok: true, text: raw }
      : { ok: false, status: 413 };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(merged) };
}

async function signCallbackStateCookie(
  secret: string,
  expectedHost: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<string> {
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const nonce = toBase64Url(nonceBytes);
  const exp = nowSec + CALLBACK_STATE_TTL_SECONDS;
  const payload = `v1.${nonce}.${exp}`;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    enc.encode(`cb_state:${normalizeHostname(expectedHost)}:${payload}`),
  );
  return `${payload}.${toBase64Url(new Uint8Array(sig))}`;
}

function peekUnverifiedJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const raw = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const pad = raw.length % 4 === 0 ? '' : '='.repeat(4 - (raw.length % 4));
    const decoded =
      typeof Buffer !== 'undefined'
        ? Buffer.from(raw + pad, 'base64').toString('utf8')
        : atob(raw + pad);
    const parsed = JSON.parse(decoded) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

async function verifyCallbackStateCookie(
  rawCookieVal: string,
  secret: string,
  expectedHost: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ ok: true; nonce: string } | { ok: false }> {
  const parts = rawCookieVal.trim().split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') return { ok: false };
  const [, nonce, expStr, sigB64] = parts;
  if (!nonce || !expStr || !sigB64 || !/^\d+$/.test(expStr)) return { ok: false };
  const exp = Number.parseInt(expStr, 10);
  if (!Number.isFinite(exp) || exp < nowSec || exp > nowSec + CALLBACK_STATE_TTL_SECONDS + 60) {
    return { ok: false };
  }
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const expectedSig = toBase64Url(
    new Uint8Array(
      await crypto.subtle.sign(
        'HMAC',
        key,
        enc.encode(`cb_state:${normalizeHostname(expectedHost)}:v1.${nonce}.${expStr}`),
      ),
    ),
  );
  if (!constantTimeEqualStrings(expectedSig, sigB64)) return { ok: false };
  return { ok: true, nonce };
}

/**
 * Stateful Route Guard engine:
 * - Syncs route & policy configuration live from the 23Pass Dashboard (`GET /api/v1/policy` + `ETag`)
 * - Verifies `v2pqc.` AES-256-GCM trusted-device cookies locally in `< 0.1 ms` (0 network calls)
 * - Auto-revokes AU cookies if replayed from a foreign country or commercial AU VPN ASN
 * - Handles `/__23pass/callback` handoff redemption offline using cached JWKS + replay guard
 */
interface BufferedSdkRouteMetric {
  bucket_hour: string;
  route_pattern: string;
  total_requests: number;
  visitors_count: number;
  blocks_total: number;
  blocks_redirect: number;
  blocks_api: number;
  monitor_would_block: number;
  verified_passes: number;
  domestic_fastpath: number;
  bypass_passes: number;
  callback_redeemed: number;
  fail_open_passes: number;
  edge_errors: number;
  reason_foreign: number;
  reason_au_vpn: number;
  reason_all_traffic: number;
  reason_insufficient_strength: number;
  reason_callback_rejected: number;
  reason_asn_unavailable: number;
  duration_ms_sum: number;
  duration_ms_max: number;
  duration_ms_count: number;
  last_seen_at: string;
}

interface BufferedSdkGeoMetric {
  bucket_hour: string;
  country: string;
  requests_total: number;
  visitors_count: number;
  blocks_total: number;
  monitor_would_block: number;
  verified_passes: number;
  domestic_fastpath: number;
  au_vpn_blocks: number;
  fail_open_passes: number;
}

type SdkMetricBlockReason =
  | 'foreign'
  | 'au_vpn'
  | 'all_traffic'
  | 'insufficient_strength'
  | 'callback_rejected'
  | 'asn_unavailable'
  | null;

interface EvaluationMetricMeta {
  skip?: boolean;
  isCallback?: boolean;
  routePattern: string;
  country: string;
  reason: SdkMetricBlockReason;
}

const MAX_SDK_BUFFERED_ROUTE_KEYS = 48;
const MAX_SDK_BUFFERED_GEO_KEYS = 48;
const DEFAULT_METRICS_FLUSH_INTERVAL_MS = 15_000;
const DEFAULT_METRICS_FLUSH_THRESHOLD = 25;
const DEFAULT_METRICS_FETCH_TIMEOUT_MS = 2_500;

export class Pass23Guard {
  private readonly config: Pass23MiddlewareConfig;
  private readonly authOrigin: string;
  private readonly cookieSecret: string;
  private readonly fetchImpl: typeof fetch;
  private readonly syncIntervalMs: number;
  private readonly fetchTimeoutMs: number;
  private readonly geoLookupTimeoutMs: number;
  private readonly geoCache: EdgeGeoLruCache;
  private readonly reportMetricsEnabled: boolean;
  private readonly metricsFlushIntervalMs: number;
  private readonly metricsFlushThreshold: number;
  private readonly metricsFetchTimeoutMs: number;
  private readonly metricsRoutes = new Map<string, BufferedSdkRouteMetric>();
  private readonly metricsGeos = new Map<string, BufferedSdkGeoMetric>();
  private metricsPendingEvents = 0;
  private lastMetricsFlushAtMs: number;
  private inflightMetricsFlush: Promise<void> | null = null;
  private metricsFlushTimer: ReturnType<typeof setTimeout> | null = null;
  private compiled: CompiledPolicyState | null = null;
  private inflightSync: Promise<CompiledPolicyState | null> | null = null;
  private syncFailureCount = 0;
  private nextSyncAllowedAtMs = 0;
  private readonly consumedJtis = new Map<string, number>();

  constructor(config: Pass23MiddlewareConfig) {
    this.config = config;
    this.authOrigin = normalizeOrigin(config.authOrigin);
    this.cookieSecret = config.cookieSecret || config.secretKey;
    this.fetchImpl = config.fetchImpl ?? defaultFetch;
    this.syncIntervalMs = config.policySyncIntervalMs ?? POLICY_SYNC_DEFAULT_INTERVAL_MS;
    this.fetchTimeoutMs = config.policyFetchTimeoutMs ?? 2000;
    this.geoLookupTimeoutMs = config.geoLookupTimeoutMs ?? DEFAULT_GEO_LOOKUP_TIMEOUT_MS;
    this.geoCache = new EdgeGeoLruCache({
      ttlMs: config.geoCacheTtlMs ?? DEFAULT_GEO_CACHE_TTL_MS,
      maxEntries: config.geoCacheMaxEntries ?? DEFAULT_GEO_CACHE_MAX_ENTRIES,
    });
    this.reportMetricsEnabled =
      config.reportMetrics !== false &&
      !config.localOnly &&
      Boolean(config.secretKey?.trim());
    this.metricsFlushIntervalMs = Math.max(
      0,
      config.metricsFlushIntervalMs ?? DEFAULT_METRICS_FLUSH_INTERVAL_MS,
    );
    this.metricsFlushThreshold = Math.max(
      1,
      config.metricsFlushThreshold ?? DEFAULT_METRICS_FLUSH_THRESHOLD,
    );
    this.metricsFetchTimeoutMs = Math.max(
      250,
      config.metricsFetchTimeoutMs ?? DEFAULT_METRICS_FETCH_TIMEOUT_MS,
    );
    // In Cloudflare Workers, isolates can hibernate immediately after a single request, so allow
    // the first request's waitUntil() flush right away; in Node/tests start the window at `Date.now()`.
    this.lastMetricsFlushAtMs = isCloudflareWorkersRuntime() ? 0 : Date.now();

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

  private async recordAndCheckReplay(jti: string, expUnixSec: number): Promise<boolean> {
    if (this.config.replayStore) {
      return Boolean(await this.config.replayStore.consumeOnce(jti, expUnixSec));
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (this.consumedJtis.size >= MAX_LOCAL_CONSUMED_JTIS) {
      for (const [k, exp] of this.consumedJtis.entries()) {
        if (exp <= nowSec) this.consumedJtis.delete(k);
      }
      // Strictly bound memory even if all entries are unexpired (FIFO oldest eviction)
      while (this.consumedJtis.size >= MAX_LOCAL_CONSUMED_JTIS) {
        const oldest = this.consumedJtis.keys().next().value;
        if (oldest === undefined) break;
        this.consumedJtis.delete(oldest);
      }
    }
    if (this.consumedJtis.has(jti)) {
      return false;
    }
    this.consumedJtis.set(jti, expUnixSec);
    return true;
  }

  getPolicyStatus(): Pass23PolicyStatus {
    const snap = this.compiled?.snapshot ?? null;
    return {
      synced: Boolean(this.compiled && this.compiled.fetchedAtMs > 0),
      hostname: snap?.hostname ?? null,
      mode: snap?.mode ?? null,
      status: snap?.status ?? null,
      etag: this.compiled?.etag ?? null,
      protectedRoutesCount: snap?.protected_routes.length ?? 0,
      fetchedAt:
        this.compiled && this.compiled.fetchedAtMs > 0
          ? new Date(this.compiled.fetchedAtMs).toISOString()
          : null,
    };
  }

  async syncPolicy(force = false): Promise<CompiledPolicyState | null> {
    if (this.config.localOnly) {
      return this.compiled;
    }
    const now = Date.now();
    if (!force && this.compiled && now - this.compiled.fetchedAtMs < this.syncIntervalMs) {
      return this.compiled;
    }
    if (!force && this.nextSyncAllowedAtMs > now) {
      return this.compiled;
    }
    const inWorkers = isCloudflareWorkersRuntime();
    if (!inWorkers && this.inflightSync) {
      return this.inflightSync;
    }

    const runSync = async (): Promise<CompiledPolicyState | null> => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.fetchTimeoutMs);
      const fetchFn = this.fetchImpl;
      try {
        const headers: Record<string, string> = {
          Authorization: `Bearer ${this.config.secretKey}`,
          Accept: 'application/json',
          [PASS23_HEADERS.SDK_CLIENT]: `${SDK_PACKAGE_NAME}/${SDK_PACKAGE_VERSION}`,
        };
        if (this.compiled?.etag) {
          headers['If-None-Match'] = this.compiled.etag;
        }
        const res = await fetchFn(`${this.authOrigin}/api/v1/policy`, {
          method: 'GET',
          redirect: 'manual',
          headers,
          signal: controller.signal,
        });
        if (res.status === 304 && this.compiled) {
          this.syncFailureCount = 0;
          this.nextSyncAllowedAtMs = 0;
          // Add ±10% jitter to avoid thundering-herd re-polls across fleets
          const jitterMs = Math.floor((Math.random() - 0.5) * this.syncIntervalMs * 0.2);
          this.compiled.fetchedAtMs = Date.now() + jitterMs;
          return this.compiled;
        }
        if (!res.ok) {
          this.recordSyncFailure();
          return this.compiled;
        }
        const raw = await res.json();
        const parsed = parseSdkPolicySnapshot(raw);
        if (!parsed) {
          this.recordSyncFailure();
          return this.compiled;
        }
        this.syncFailureCount = 0;
        this.nextSyncAllowedAtMs = 0;
        this.compiled = compilePolicy(parsed, res.headers.get('ETag'));
        return this.compiled;
      } catch {
        this.recordSyncFailure();
        // Stale-while-error: continue using last known good policy during any 23Pass outage
        return this.compiled;
      } finally {
        clearTimeout(timer);
        if (!inWorkers) {
          this.inflightSync = null;
        }
      }
    };

    if (inWorkers) {
      return runSync();
    }

    this.inflightSync = runSync();
    return this.inflightSync;
  }

  private recordSyncFailure(): void {
    this.syncFailureCount = Math.min(this.syncFailureCount + 1, 6);
    const backoffMs = Math.min(5_000 * Math.pow(2, this.syncFailureCount - 1), 60_000);
    const jitterMs = Math.floor(Math.random() * 1_000);
    this.nextSyncAllowedAtMs = Date.now() + backoffMs + jitterMs;
  }

  private async lookupEdgeGeo(
    prefix: string,
    policy: CompiledPolicyState,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): Promise<EdgeGeoCacheEntry | null> {
    const geoToken = policy.snapshot.geo_token;
    if (!geoToken) return null;

    return this.geoCache.getOrLoad(prefix, async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.geoLookupTimeoutMs);
      const fetchFn = this.fetchImpl;
      try {
        const origin = normalizeOrigin(policy.snapshot.auth_origin || this.authOrigin);
        const res = await fetchFn(`${origin}/api/v1/geo`, {
          method: 'POST',
          redirect: 'manual',
          headers: {
            Authorization: `Bearer ${geoToken}`,
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          body: JSON.stringify({ prefix }),
          signal: controller.signal,
        });
        if (res.status === 401 && !this.config.localOnly) {
          // Geo token rotated or expired — trigger background policy refresh
          const refresh = this.syncPolicy(true).catch(() => this.compiled);
          if (waitUntil) waitUntil(refresh);
          else void refresh;
          return null;
        }
        if (!res.ok) {
          return null;
        }
        const payload = (await res.json().catch(() => null)) as SdkGeoLookupResponse | null;
        if (!payload || typeof payload !== 'object') return null;
        const country = readValidIsoCountry(payload.country) ?? 'XX';
        const asn = parsePositiveInt(payload.asn);
        const isAuVpn = payload.is_au_vpn === true;
        return { country, asn, isAuVpn };
      } catch {
        return null;
      } finally {
        clearTimeout(timer);
      }
    });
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

  private async handleSignedProbe(
    request: Request,
    policy: CompiledPolicyState | null,
  ): Promise<Response | null> {
    const probeHeader = request.headers.get(PASS23_HEADERS.PROBE);
    if (!probeHeader) return null;
    const verified = await verifyProbeChallenge(probeHeader, this.config.secretKey);
    if (!verified.valid) return null;

    const snap = policy?.snapshot ?? null;
    const mode = snap ? snap.mode : 'unknown';
    const policyEtag = policy?.etag ?? '';
    const proof = await signProbeResponseProof(
      {
        tsSec: verified.tsSec,
        nonce: verified.nonce,
        siteKey: this.config.siteKey,
        mode,
        policyEtag,
      },
      this.config.secretKey,
    );

    return Response.json(
      {
        ok: true,
        probe_version: 1,
        nonce: verified.nonce,
        sdk: SDK_PACKAGE_NAME,
        sdk_version: SDK_PACKAGE_VERSION,
        site_key: this.config.siteKey,
        hostname: snap?.hostname ?? '',
        status: snap ? snap.status : 'policy_unavailable',
        mode,
        route_strategy: snap?.route_strategy ?? null,
        protected_routes_count: snap?.protected_routes.length ?? 0,
        gate_policy: snap?.gate_policy ?? null,
        policy_etag: policy?.etag ?? null,
        policy_synced: Boolean(policy && policy.fetchedAtMs > 0),
        local_only: Boolean(this.config.localOnly),
        trusted_geo_provider: this.config.trustedGeoProvider ?? 'auto',
        geo_lookup_enabled:
          this.config.geoLookup !== false && !this.config.localOnly && Boolean(snap?.geo_token),
        proof,
      },
      {
        status: 200,
        headers: { 'Cache-Control': 'no-store' },
      },
    );
  }

  private async resolveEffectiveGeo(
    geo: ReturnType<typeof extractClientGeo>,
    policy: CompiledPolicyState,
    trustedGeoProvider: TrustedGeoProvider,
    effectiveFailOpen: boolean,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): Promise<{
    resolvedCountry: string;
    resolvedGeoConflict: boolean;
    effectiveAsn: number | null;
    isAuVpn: boolean;
    geoLookupFailedClosed: boolean;
    edgeGeoLookupErrored: boolean;
    countryVerified: boolean;
  }> {
    const snap = policy.snapshot;
    let resolvedCountry = geo.country;
    let resolvedGeoConflict = geo.geoConflict;
    const resolvedAsns = [...geo.asns];
    let edgeIsAuVpn = geo.edgeHeaderAuVpn;
    let geoLookupFailedClosed = false;
    let edgeGeoLookupErrored = false;

    const isPinnedCdn =
      trustedGeoProvider === 'cloudflare' ||
      trustedGeoProvider === 'vercel' ||
      trustedGeoProvider === 'cloudfront' ||
      trustedGeoProvider === 'gcp';
    const geoLookupEnabled =
      this.config.geoLookup !== false && !this.config.localOnly && Boolean(snap.geo_token);
    const publicPrefix =
      geo.clientIpInfo && !geo.clientIpInfo.isPrivate ? geo.clientIpInfo.prefix : null;

    let edgeGeoConfirmed = false;
    let authoritativeEdgeAsn: number | null = null;
    const needsEdgeLookup =
      geoLookupEnabled &&
      !geo.usedDevHeader &&
      !geo.hasNativeCf &&
      trustedGeoProvider !== 'none' &&
      publicPrefix !== null &&
      (trustedGeoProvider === 'edge' ||
        trustedGeoProvider === 'auto' ||
        (isPinnedCdn && resolvedCountry === 'AU' && snap.block_au_vpns && !edgeIsAuVpn));

    if (needsEdgeLookup && publicPrefix) {
      const edgeHit = await this.lookupEdgeGeo(publicPrefix, policy, waitUntil);
      if (edgeHit) {
        edgeGeoConfirmed = true;
        if (trustedGeoProvider === 'edge' || trustedGeoProvider === 'auto') {
          resolvedCountry = edgeHit.country;
          resolvedGeoConflict = false;
          resolvedAsns.length = 0;
        }
        if (edgeHit.asn !== null) {
          authoritativeEdgeAsn = edgeHit.asn;
          if (!resolvedAsns.includes(edgeHit.asn)) {
            resolvedAsns.push(edgeHit.asn);
          }
        }
        edgeIsAuVpn = edgeIsAuVpn || edgeHit.isAuVpn;
      } else if (
        trustedGeoProvider === 'edge' ||
        trustedGeoProvider === 'auto' ||
        (isPinnedCdn &&
          this.config.failClosedOnGeoLookupError === true &&
          !effectiveFailOpen)
      ) {
        // Fail closed when edge geo lookup is unavailable so spoofed client headers cannot grant fast-path
        // (and on pinned CDNs when failClosedOnGeoLookupError is explicitly opted in).
        resolvedCountry = 'XX';
        geoLookupFailedClosed = true;
        if (trustedGeoProvider === 'edge' || trustedGeoProvider === 'auto') {
          edgeGeoLookupErrored = true;
        }
      }
    }

    // MED-09: In `auto` mode without native Workers `request.cf` (and without explicit dev headers),
    // never trust unverified CDN country headers (`CF-IPCountry: AU`, etc.) to establish `AU` unless
    // confirmed by a successful `/api/v1/geo` lookup — even when edge geo lookup is disabled,
    // unavailable (`localOnly`, `geoLookup: false`, missing `geo_token`, private/missing IP), or under `failOpen: true`.
    // Non-AU foreign country signals (e.g. `RU`) remain intact for geo-jump revocation.
    if (
      trustedGeoProvider === 'auto' &&
      !geo.usedDevHeader &&
      !geo.hasNativeCf &&
      !edgeGeoConfirmed &&
      resolvedCountry === 'AU'
    ) {
      resolvedCountry = 'XX';
      geoLookupFailedClosed = true;
    }

    // MED-04: Prefer authoritative `/api/v1/geo` ASN over raw header ASNs (preventing spoofed
    // geo-satellite ASNs from exempting latency checks), while still scanning all observed ASNs
    // against `policy.auVpnAsns` so known VPN ASNs always fail closed.
    const matchedVpnAsn =
      resolvedAsns.find((candidate) => policy.auVpnAsns.has(candidate)) ?? null;
    const effectiveAsn = matchedVpnAsn ?? authoritativeEdgeAsn ?? resolvedAsns[0] ?? null;
    const isAuVpn =
      resolvedCountry === 'AU' &&
      snap.block_au_vpns &&
      (edgeIsAuVpn || matchedVpnAsn !== null);

    // P17-HIGH-02: Only treat country signals as verified/authoritative when produced by
    // native Workers `request.cf`, an explicitly pinned CDN provider, a successful `/api/v1/geo`
    // lookup, or explicit dev headers. Unverified CDN headers in `auto` mode may never satisfy
    // `allowed_physical_countries` geofences or seal `session_country`.
    const countryVerified = Boolean(
      geo.usedDevHeader || geo.hasNativeCf || isPinnedCdn || edgeGeoConfirmed,
    );

    return {
      resolvedCountry,
      resolvedGeoConflict,
      effectiveAsn,
      isAuVpn,
      geoLookupFailedClosed,
      edgeGeoLookupErrored,
      countryVerified,
    };
  }

  private async handleCallback(
    request: Request,
    url: URL,
    policy: CompiledPolicyState,
    callbackGeo: {
      resolvedCountry: string;
      resolvedGeoConflict: boolean;
      isAuVpn: boolean;
      countryVerified: boolean;
    },
    meta?: EvaluationMetricMeta,
  ): Promise<Response> {
    const method = request.method.toUpperCase();
    // MED-11: Disallow GET (and other non-POST verbs) for callback token redemption to prevent
    // browser GET Login CSRF / session fixation and token leakage in URL logs/Referer headers.
    // (Authenticated GET /__23pass/callback with X-23Pass-Probe is already handled before handleCallback.)
    if (method !== 'POST') {
      return Response.json(
        {
          error: 'Callback token redemption requires POST.',
          code: 'callback_post_required',
        },
        {
          status: 405,
          headers: {
            Allow: 'POST',
            'Cache-Control': 'no-store',
          },
        },
      );
    }

    let token = url.searchParams.get(CALLBACK_TOKEN_PARAM)?.trim() ?? '';
    let nextPath = sanitizeRelativeNextPath(url.searchParams.get(CALLBACK_NEXT_PARAM));
    let bodyMode: string | undefined;
    let bodyCbRetry: string | undefined;

    if (method === 'POST') {
      const ct = (request.headers.get('Content-Type') ?? '').toLowerCase();
      if (ct.includes('application/x-www-form-urlencoded') || ct.includes('application/json')) {
        const bodyRead = await readBoundedTextBody(request, MAX_CALLBACK_BODY_BYTES);
        if (!bodyRead.ok) {
          return Response.json(
            { error: 'payload_too_large', message: 'Callback request body exceeds 64 KB limit.' },
            { status: 413, headers: { 'Cache-Control': 'no-store' } },
          );
        }
        if (ct.includes('application/x-www-form-urlencoded')) {
          const form = new URLSearchParams(bodyRead.text);
          token = form.get(CALLBACK_TOKEN_PARAM)?.trim() || token;
          nextPath = sanitizeRelativeNextPath(form.get(CALLBACK_NEXT_PARAM) || nextPath);
          bodyMode = form.get('mode')?.trim() || undefined;
          bodyCbRetry = form.get('cb_retry')?.trim() || undefined;
        } else {
          let body: { pass_token?: string; next?: string; mode?: string } | null = null;
          try {
            const parsed = JSON.parse(bodyRead.text) as unknown;
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
              body = parsed as { pass_token?: string; next?: string; mode?: string };
            }
          } catch {
            body = null;
          }
          token = body?.pass_token?.trim() || token;
          nextPath = sanitizeRelativeNextPath(body?.next || nextPath);
          bodyMode = body?.mode?.trim() || undefined;
        }
      }
    }

    if (!token) {
      return Response.json({ error: 'Missing pass_token' }, { status: 400 });
    }

    const expectedHost = policy.snapshot.hostname;
    const expectedIssuer = normalizeOrigin(policy.snapshot.auth_origin || this.authOrigin);
    const insecureLocal =
      this.config.allowInsecureLocalCookie === true ||
      (url.protocol === 'http:' && isLocalHostname(url.host) && isLocalHostname(expectedHost));

    const wantsJsonCallback = wantsJsonTokenCallbackResponse(request.headers, bodyMode);
    const reqContentType = (request.headers.get('Content-Type') ?? '').toLowerCase();
    const isHtmlBrowserNav =
      !wantsJsonCallback &&
      !reqContentType.includes('application/json') &&
      isHtmlBrowserCallbackNavigation(request.headers);

    // Enforce HMAC-signed callback state cookie on browser cookie issuance (Login CSRF defense).
    const reqCookies = parseCookies(request.headers.get('Cookie'));
    const rawStateCookie =
      reqCookies.get(PROD_CALLBACK_STATE_COOKIE) ??
      (insecureLocal ? reqCookies.get(DEV_CALLBACK_STATE_COOKIE) : undefined);
    const stateClearHeaders: string[] = [];
    if (reqCookies.has(PROD_CALLBACK_STATE_COOKIE)) {
      stateClearHeaders.push(
        `${PROD_CALLBACK_STATE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=None; Secure`,
      );
    }
    if (reqCookies.has(DEV_CALLBACK_STATE_COOKIE)) {
      stateClearHeaders.push(
        `${DEV_CALLBACK_STATE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax`,
      );
    }
    let expectedCbStateHash: string | null = null;
    if (rawStateCookie !== undefined) {
      const stateCheck = await verifyCallbackStateCookie(
        rawStateCookie,
        this.cookieSecret,
        expectedHost,
      );
      if (!stateCheck.ok) {
        return buildCallbackStateErrorResponse({
          code: 'invalid_callback_state',
          error: 'Invalid or expired callback state cookie',
          nextPath,
          expectedHost,
          isHtmlBrowser: isHtmlBrowserNav,
          extraHeaders: stateClearHeaders,
        });
      }
      expectedCbStateHash = await computeCallbackStateHash(stateCheck.nonce);
    }

    const checkCbStateBinding = (
      tokenCbStateHash: string | undefined,
      _tokenUse: string | undefined,
      lane: string | undefined,
    ): Response | null => {
      if (isBreakGlassSessionLane(lane)) {
        return null;
      }
      const hasTokenCbStateHash =
        typeof tokenCbStateHash === 'string' && tokenCbStateHash.length > 0;
      if (!expectedCbStateHash && !hasTokenCbStateHash) {
        return null;
      }
      // MED-01 (Internal Pentest #6) & HIGH-05 (Internal Pentest #8): Unconditionally enforce
      // bidirectional cryptographic cb_state_hash binding on non-break-glass callbacks:
      // 1) Whenever expectedCbStateHash is present, the token MUST carry a matching cb_state_hash.
      // 2) Conversely, whenever the token carries a cb_state_hash, a valid matching callback state
      //    cookie (expectedCbStateHash) MUST be present — even for JSON/token-mode callbacks,
      //    same-origin JSON POSTs, or requireCallbackState: false.
      if (
        !expectedCbStateHash ||
        !hasTokenCbStateHash ||
        !CB_STATE_HASH_RE.test(tokenCbStateHash) ||
        !constantTimeEqualStrings(expectedCbStateHash, tokenCbStateHash)
      ) {
        return buildCallbackStateErrorResponse({
          code: 'callback_state_mismatch',
          error: 'Callback state binding mismatch (restart verification from the protected site)',
          nextPath,
          expectedHost,
          isHtmlBrowser: isHtmlBrowserNav,
          extraHeaders: stateClearHeaders,
        });
      }
      return null;
    };

    const secFetchSite = (request.headers.get('Sec-Fetch-Site') ?? '').trim().toLowerCase();
    const rawOriginHeader = request.headers.get('Origin');
    const normalizedOrigin = normalizeOriginHeader(rawOriginHeader);
    const expectedSiteOrigin = `${insecureLocal && url.protocol === 'http:' ? 'http:' : 'https:'}//${normalizeHostname(expectedHost)}`;
    const originMatches = normalizedOrigin !== null && normalizedOrigin === expectedSiteOrigin;
    const originMismatch =
      rawOriginHeader !== null && rawOriginHeader.trim() !== '' && !originMatches;
    const isSameOriginJsonPost =
      method === 'POST' &&
      reqContentType.includes('application/json') &&
      !originMismatch &&
      (secFetchSite === 'same-origin' || (secFetchSite === '' && originMatches));
    const requireStateForBrowserCookie =
      this.config.requireCallbackState !== false &&
      !wantsJsonCallback &&
      !isSameOriginJsonPost;
    const missingRequiredStateCookie =
      requireStateForBrowserCookie && rawStateCookie === undefined;
    // Privacy browsers (Brave iOS Shields, Safari ITP, Firefox Strict) may withhold SameSite=None
    // cookies on cross-site form POSTs from auth.23pass.com even when the browser holds a valid
    // first-party __Host-23pass_cb_state cookie. A single same-origin POST retry (cb_retry=1,
    // without setting any cookie or consuming JTI) lets first-party cookies attach while preserving
    // identical Login CSRF defense when the browser never held a valid state cookie.
    const canAttemptSameOriginRetry =
      missingRequiredStateCookie &&
      method === 'POST' &&
      reqContentType.includes('application/x-www-form-urlencoded') &&
      isHtmlBrowserNav &&
      secFetchSite !== 'same-origin' &&
      bodyCbRetry !== '1' &&
      isCompactJwtSyntax(token);

    let claims: Pass23EdgeJwtClaims | null = null;

    if (policy.jwkResolver) {
      const requirePqc = this.config.requirePqc ?? policy.jwkResolver.pqcKeys.length > 0;
      const localCheck = await verifyEdgeJwt(token, policy.jwkResolver, {
        expectedIssuer,
        expectedAudience: expectedHost,
        requirePqc,
      });
      if (!localCheck.valid) {
        return Response.json(
          { error: 'Invalid or expired 23Pass verification token', code: localCheck.code },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      // MED-01 (Internal Pentest #6): Enforce `token_use === 'callback'` on local JWKS
      // callback verification (matching remote `/api/v1/verify`, Python, and WordPress SDKs)
      // so `session`, `sdk_action`, or untagged Edge JWTs cannot be replayed to `/__23pass/callback`.
      if (
        (!isInteractiveSessionLane(localCheck.claims.kyc_lane) &&
          !isBreakGlassSessionLane(localCheck.claims.kyc_lane)) ||
        localCheck.claims.token_use !== 'callback'
      ) {
        return Response.json(
          {
            error: 'Only interactive 23Pass verification tokens can establish a session cookie',
            code: 'invalid_token_lane',
          },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      // Reject missing callback state BEFORE consuming JTI replay guard (except out-of-band Break-Glass passes)
      if (missingRequiredStateCookie && !isBreakGlassSessionLane(localCheck.claims.kyc_lane)) {
        if (canAttemptSameOriginRetry) {
          if (meta) meta.skip = true;
          return buildSameOriginCallbackRetryResponse(token, nextPath);
        }
        return buildCallbackStateErrorResponse({
          code: 'missing_callback_state',
          error: 'Missing required callback state cookie (restart verification from the protected site)',
          nextPath,
          expectedHost,
          isHtmlBrowser: isHtmlBrowserNav,
        });
      }
      // MED-11: Enforce cryptographic cb_state_hash binding BEFORE consuming JTI replay guard
      const cbBindErr = checkCbStateBinding(
        localCheck.claims.cb_state_hash,
        localCheck.claims.token_use,
        localCheck.claims.kyc_lane,
      );
      if (cbBindErr) {
        return cbBindErr;
      }
      if (!(await this.recordAndCheckReplay(localCheck.claims.jti, localCheck.claims.exp))) {
        return Response.json(
          { error: 'This 23Pass handoff token has already been redeemed', code: 'token_replayed' },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      claims = localCheck.claims;
    } else {
      const peekedPayload = isCompactJwtSyntax(token) ? peekUnverifiedJwtPayload(token) : null;
      const peekedLane =
        typeof peekedPayload?.kyc_lane === 'string' ? peekedPayload.kyc_lane : undefined;
      const peekedTokenUse =
        typeof peekedPayload?.token_use === 'string' ? peekedPayload.token_use : undefined;
      const peekedCbStateHash =
        peekedPayload && peekedPayload.cb_state_hash !== undefined
          ? typeof peekedPayload.cb_state_hash === 'string'
            ? peekedPayload.cb_state_hash
            : ''
          : undefined;
      // Bounce same-origin BEFORE calling remote /api/v1/verify so the one-time JTI is not consumed.
      if (canAttemptSameOriginRetry && !isBreakGlassSessionLane(peekedLane)) {
        if (meta) meta.skip = true;
        return buildSameOriginCallbackRetryResponse(token, nextPath);
      }
      // LOW-13: Fail closed on missing callback state BEFORE calling remote /api/v1/verify for
      // compact JWTs so unauthenticated probes never burn a victim's single-use JTI (matching Python/WP).
      if (
        missingRequiredStateCookie &&
        isCompactJwtSyntax(token) &&
        !isBreakGlassSessionLane(peekedLane)
      ) {
        return buildCallbackStateErrorResponse({
          code: 'missing_callback_state',
          error: 'Missing required callback state cookie (restart verification from the protected site)',
          nextPath,
          expectedHost,
          isHtmlBrowser: isHtmlBrowserNav,
        });
      }
      // MED-11: Pre-check cb_state_hash on compact JWT BEFORE remote /api/v1/verify so Login CSRF cannot burn JTI
      if (peekedPayload) {
        const preBindErr = checkCbStateBinding(peekedCbStateHash, peekedTokenUse, peekedLane);
        if (preBindErr) {
          return preBindErr;
        }
      }
      const remote = await verifyPass23Token({
        token,
        secretKey: this.config.secretKey,
        authOrigin: this.authOrigin,
        expectedHostname: expectedHost,
        expectedTokenUse: 'callback',
        requiredStrength: 'lite',
        fetchImpl: this.fetchImpl,
      });
      if (!remote.valid || !remote.user_id || !remote.jti) {
        return Response.json(
          { error: remote.error ?? 'Invalid 23Pass verification token', code: remote.code },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      if (missingRequiredStateCookie && !isBreakGlassSessionLane(remote.kyc_lane)) {
        return buildCallbackStateErrorResponse({
          code: 'missing_callback_state',
          error: 'Missing required callback state cookie (restart verification from the protected site)',
          nextPath,
          expectedHost,
          isHtmlBrowser: isHtmlBrowserNav,
        });
      }
      if (
        (!isInteractiveSessionLane(remote.kyc_lane) &&
          !isBreakGlassSessionLane(remote.kyc_lane)) ||
        remote.token_use === 'sdk_action'
      ) {
        return Response.json(
          {
            error: 'Only interactive 23Pass verification tokens can establish a session cookie',
            code: 'invalid_token_lane',
          },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      const verifiedCbStateHash =
        typeof remote.cb_state_hash === 'string' && remote.cb_state_hash.length > 0
          ? remote.cb_state_hash
          : peekedCbStateHash;
      const postBindErr = checkCbStateBinding(
        verifiedCbStateHash,
        remote.token_use ?? peekedTokenUse,
        remote.kyc_lane,
      );
      if (postBindErr) {
        return postBindErr;
      }
      // INFO-01 (Internal Pentest #7): Enforce strict `token_use === 'callback'` allowlist when present.
      if (remote.token_use !== undefined && remote.token_use !== 'callback') {
        return Response.json(
          {
            error: 'Only callback handoff tokens can establish a session cookie',
            code: 'invalid_token_use',
          },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
      const isRemoteBreakGlass = isBreakGlassSessionLane(remote.kyc_lane);
      const isRemoteBreakGlassUnverified = remote.kyc_lane === 'break_glass_unverified';
      const nowSec = Math.floor(Date.now() / 1000);
      const parsedRemoteIat =
        typeof remote.issued_at === 'string' && remote.issued_at.trim()
          ? Math.floor(Date.parse(remote.issued_at) / 1000)
          : NaN;
      const remoteIat =
        Number.isFinite(parsedRemoteIat) && parsedRemoteIat > 0
          ? Math.min(parsedRemoteIat, nowSec)
          : nowSec;
      claims = {
        iss: expectedIssuer,
        sub: remote.user_id,
        aud: expectedHost,
        iat: remoteIat,
        exp: nowSec + 12 * 3600,
        jti: remote.jti,
        kyc_verified: isRemoteBreakGlassUnverified ? false : true,
        kyc_lane: remote.kyc_lane,
        kyc_strength: isRemoteBreakGlassUnverified
          ? undefined
          : isLiteIdentityLane(remote.kyc_lane)
            ? 'lite'
            : remote.kyc_lane === 'strong_id_sms_bank'
              ? 'strong'
              : (remote.kyc_strength ?? 'standard'),
        ...(remote.records_match_status && !isRemoteBreakGlassUnverified
          ? { records_match_status: remote.records_match_status }
          : {}),
        ...(remote.hardware_key_verified === true && !isRemoteBreakGlassUnverified
          ? { hwk: true }
          : {}),
        ...(remote.email_verified === true && !isRemoteBreakGlassUnverified
          ? { email_verified: true }
          : {}),
        ...(remote.email_policy_hash && !isRemoteBreakGlassUnverified
          ? { email_policy_hash: remote.email_policy_hash }
          : {}),
        ...(Array.isArray(remote.scopes) && remote.scopes.length > 0 && !isRemoteBreakGlassUnverified
          ? { scopes: remote.scopes }
          : {}),
        ...(isRemoteBreakGlass && typeof remote.session_max_age === 'number'
          ? { session_max_age: remote.session_max_age }
          : {}),
        ...(isRemoteBreakGlass && Array.isArray(remote.allowed_routes)
          ? { allowed_routes: remote.allowed_routes }
          : {}),
        ...(isRemoteBreakGlass && remote.break_glass_code
          ? { break_glass_code: remote.break_glass_code }
          : {}),
        country: remote.country ?? 'AU',
      };
    }

    if (isClaimsRevokedByPolicy(claims, policy)) {
      return Response.json(
        {
          error: 'This 23Pass verification profile has been cleared and revoked',
          code: 'session_revoked',
        },
        { status: 403, headers: { 'Cache-Control': 'no-store' } },
      );
    }

    const isBreakGlass = isBreakGlassSessionLane(claims.kyc_lane);
    if (isBreakGlass) {
      if (
        typeof claims.session_max_age !== 'number' ||
        !Number.isInteger(claims.session_max_age) ||
        claims.session_max_age < 60 ||
        claims.session_max_age > 86_400 ||
        !Array.isArray(claims.allowed_routes) ||
        claims.allowed_routes.length === 0
      ) {
        return Response.json(
          {
            error: 'Break-glass handoff token missing valid session_max_age or allowed_routes',
            code: 'invalid_break_glass_claims',
          },
          { status: 403, headers: { 'Cache-Control': 'no-store' } },
        );
      }
    }

    const rawConfiguredSessionDays =
      this.config.sessionDays ?? policy.snapshot.session_ttl_days ?? DEFAULT_SESSION_TTL_DAYS;
    const configuredSessionDays = Number.isFinite(rawConfiguredSessionDays)
      ? Math.max(0, Math.min(90, Math.floor(rawConfiguredSessionDays)))
      : DEFAULT_SESSION_TTL_DAYS;
    const isActionOnlySession = !isBreakGlass && configuredSessionDays === 0;
    const rawActionTtl = this.config.actionSessionTtlSeconds ?? DEFAULT_ACTION_SESSION_TTL_SECONDS;
    const actionSessionTtlSeconds = Number.isFinite(rawActionTtl)
      ? Math.max(
          MIN_ACTION_SESSION_TTL_SECONDS,
          Math.min(MAX_ACTION_SESSION_TTL_SECONDS, Math.floor(rawActionTtl)),
        )
      : DEFAULT_ACTION_SESSION_TTL_SECONDS;
    const defaultMaxAgeSeconds = isActionOnlySession
      ? actionSessionTtlSeconds
      : Math.max(1, configuredSessionDays) * 24 * 60 * 60;
    const maxAgeSeconds = isBreakGlass
      ? Math.max(60, Math.min(86_400, Math.floor(claims.session_max_age!)))
      : typeof claims.session_max_age === 'number' &&
          Number.isInteger(claims.session_max_age) &&
          claims.session_max_age >= 60
        ? Math.min(defaultMaxAgeSeconds, claims.session_max_age)
        : defaultMaxAgeSeconds;
    const nowSec = Math.floor(Date.now() / 1000);
    const sessionIat =
      typeof claims.iat === 'number' && Number.isFinite(claims.iat) && claims.iat > 0
        ? Math.min(Math.floor(claims.iat), nowSec)
        : nowSec;
    // MED-19 & P17-HIGH-02: Preserve Tor sentinel `'T1'` when sealing `session_country`, but
    // ONLY seal `session_country` from a verified geo source (`countryVerified === true`) so
    // spoofed non-AU CDN headers in `auto` mode can never poison `session_country`.
    const verifiedSessionCountry =
      callbackGeo.countryVerified &&
      !callbackGeo.resolvedGeoConflict &&
      callbackGeo.resolvedCountry !== 'XX' &&
      /^(?:[A-Z]{2}|T1)$/.test(callbackGeo.resolvedCountry)
        ? callbackGeo.resolvedCountry
        : undefined;
    const sessionExp = isBreakGlass
      ? Math.min(nowSec + maxAgeSeconds, sessionIat + 86_400)
      : nowSec + maxAgeSeconds;
    const sessionClaims: Pass23EdgeJwtClaims = {
      ...claims,
      iat: sessionIat,
      exp: sessionExp,
      ...(verifiedSessionCountry ? { session_country: verifiedSessionCountry } : {}),
      ...(verifiedSessionCountry === 'AU' && callbackGeo.isAuVpn ? { session_au_vpn: true } : {}),
      token_use: 'session',
    };

    const sealed = await sealEdgeSessionToken(sessionClaims, this.cookieSecret);
    if (wantsJsonTokenCallbackResponse(request.headers, bodyMode)) {
      const jsonCbHeaders = new Headers({ 'Cache-Control': 'no-store' });
      for (const clr of stateClearHeaders) {
        jsonCbHeaders.append('Set-Cookie', clr);
      }
      return Response.json(
        {
          ok: true,
          token_type: '23pass',
          header: PASS23_HEADERS.TOKEN,
          session_token: sealed,
          expires_at: new Date(sessionClaims.exp * 1000).toISOString(),
          user_id: sessionClaims.sub,
          kyc_lane: sessionClaims.kyc_lane,
          kyc_strength: sessionClaims.kyc_strength ?? 'standard',
          ...(sessionClaims.records_match_status
            ? { records_match_status: sessionClaims.records_match_status }
            : {}),
          hardware_key_verified: sessionClaims.hwk === true,
          country: sessionClaims.session_country ?? sessionClaims.country,
        },
        {
          status: 200,
          headers: jsonCbHeaders,
        },
      );
    }

    const cookieName = insecureLocal ? DEV_SESSION_COOKIE_NAME : SESSION_COOKIE_NAME;
    const cookieAttrs = [
      `${cookieName}=${sealed}`,
      'Path=/',
      ...(isActionOnlySession ? [] : [`Max-Age=${maxAgeSeconds}`]),
      'HttpOnly',
      'SameSite=Lax',
      ...(insecureLocal ? [] : ['Secure']),
    ].join('; ');

    const cbResHeaders = new Headers({
      Location: nextPath,
      'Cache-Control': 'no-store',
    });
    cbResHeaders.append('Set-Cookie', cookieAttrs);
    for (const clr of stateClearHeaders) {
      cbResHeaders.append('Set-Cookie', clr);
    }

    return new Response(null, {
      status: method === 'POST' ? 303 : 302,
      headers: cbResHeaders,
    });
  }

  /**
   * Flushes any buffered Route Guard route/geo metrics to `POST /api/v1/metrics`.
   * Strictly fail-silent (never throws) and safe to call from `SIGTERM` shutdown hooks or `ctx.waitUntil()`.
   */
  async flushMetrics(): Promise<void> {
    if (!this.reportMetricsEnabled) return;
    if (this.metricsFlushTimer) {
      clearTimeout(this.metricsFlushTimer);
      this.metricsFlushTimer = null;
    }
    const inWorkers = isCloudflareWorkersRuntime();
    if (!inWorkers && this.inflightMetricsFlush) {
      return this.inflightMetricsFlush;
    }
    if (this.metricsRoutes.size === 0 && this.metricsGeos.size === 0) {
      return;
    }

    const routesBatch = Array.from(this.metricsRoutes.values());
    const geosBatch = Array.from(this.metricsGeos.values());
    this.metricsRoutes.clear();
    this.metricsGeos.clear();
    this.metricsPendingEvents = 0;
    this.lastMetricsFlushAtMs = Date.now();

    const targetOrigin = normalizeOrigin(this.compiled?.snapshot.auth_origin || this.authOrigin);
    const body = JSON.stringify({
      source: inWorkers ? 'node-sdk-cf-worker' : 'node-sdk',
      routes: routesBatch,
      geos: geosBatch,
    });

    const runFlush = async (): Promise<void> => {
      let timer: ReturnType<typeof setTimeout> | null = null;
      try {
        const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
        if (controller) {
          timer = setTimeout(() => controller.abort(), this.metricsFetchTimeoutMs);
          if (typeof timer === 'object' && timer && 'unref' in timer) {
            (timer as NodeJS.Timeout).unref();
          }
        }
        const fetchFn = this.fetchImpl;
        const res = await fetchFn(`${targetOrigin}/api/v1/metrics`, {
          method: 'POST',
          redirect: 'manual',
          headers: {
            Authorization: `Bearer ${this.config.secretKey}`,
            'Content-Type': 'application/json',
            [PASS23_HEADERS.SDK_CLIENT]: `${SDK_PACKAGE_NAME}/${SDK_PACKAGE_VERSION}`,
          },
          body,
          ...(controller ? { signal: controller.signal } : {}),
        });
        await res.body?.cancel().catch(() => undefined);
      } catch {
        // Strictly fail-silent: telemetry transport failures must never affect application traffic.
      } finally {
        if (timer) clearTimeout(timer);
        if (!inWorkers) {
          this.inflightMetricsFlush = null;
        }
      }
    };

    if (inWorkers) {
      return runFlush();
    }

    this.inflightMetricsFlush = runFlush();
    return this.inflightMetricsFlush;
  }

  private recordEvaluationMetric(
    outcome: Pass23EvaluationOutcome,
    meta: EvaluationMetricMeta,
    durationMs: number,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): void {
    if (!this.reportMetricsEnabled || meta.skip) return;

    let visitors = 0;
    let blocksTotal = 0;
    let blocksRedirect = 0;
    let blocksApi = 0;
    let monitorWouldBlock = 0;
    let verifiedPasses = 0;
    let domesticFastpath = 0;
    let bypassPasses = 0;
    let callbackRedeemed = 0;
    let failOpenPasses = 0;
    let edgeErrors = 0;
    let reason: SdkMetricBlockReason = null;

    if (meta.isCallback && outcome.action === 'respond') {
      const status = outcome.response.status;
      if (status >= 200 && status < 400) {
        callbackRedeemed = 1;
      } else {
        blocksTotal = 1;
        blocksApi = 1;
        visitors = 1;
        reason = 'callback_rejected';
      }
    } else if (outcome.action === 'allow') {
      switch (outcome.context.decision) {
        case 'unmatched_passthrough':
          return;
        case 'bypass_path':
        case 'ip_allowlist':
        case 'verified_bot':
          bypassPasses = 1;
          break;
        case 'verified_cookie':
        case 'verified_token':
        case 'break_glass_id':
        case 'break_glass_unverified':
          verifiedPasses = 1;
          visitors = 1;
          break;
        case 'domestic_fastpath':
          domesticFastpath = 1;
          visitors = 1;
          break;
        case 'monitor_would_gate':
          monitorWouldBlock = 1;
          visitors = 1;
          reason = meta.reason;
          break;
        case 'fail_open':
          failOpenPasses = 1;
          visitors = 1;
          break;
      }
    } else {
      const status = outcome.response.status;
      if (status >= 500) {
        edgeErrors = 1;
      } else if (status === 302) {
        blocksTotal = 1;
        blocksRedirect = 1;
        visitors = 1;
        reason = meta.reason;
      } else {
        blocksTotal = 1;
        blocksApi = 1;
        visitors = 1;
        reason = meta.reason;
      }
    }

    const nowDate = new Date();
    const nowIso = nowDate.toISOString();
    const bucketHour = `${nowIso.slice(0, 13)}:00:00.000Z`;
    const cleanDuration = Math.min(600_000, Math.max(0, Math.round(durationMs)));
    let routePattern = (meta.routePattern || '/*')
      .replace(/[\r\n\x00-\x1f\x7f]/g, '')
      .split(/[?#]/, 1)[0]!
      .trim()
      .slice(0, 120) || '/*';
    const rawCountry = (meta.country || 'XX').trim().toUpperCase();
    let country = /^[A-Z]{2}$/.test(rawCountry) ? rawCountry : 'XX';

    let routeKey = `${bucketHour}\0${routePattern}`;
    if (!this.metricsRoutes.has(routeKey) && this.metricsRoutes.size >= MAX_SDK_BUFFERED_ROUTE_KEYS) {
      routePattern = '/*';
      routeKey = `${bucketHour}\0${routePattern}`;
    }
    const existingRoute = this.metricsRoutes.get(routeKey);
    const rForeign = reason === 'foreign' ? 1 : 0;
    const rAuVpn = reason === 'au_vpn' ? 1 : 0;
    const rAllTraffic = reason === 'all_traffic' ? 1 : 0;
    const rStrength = reason === 'insufficient_strength' ? 1 : 0;
    const rCallback = reason === 'callback_rejected' ? 1 : 0;
    const rAsnUnavail = reason === 'asn_unavailable' ? 1 : 0;

    if (existingRoute) {
      existingRoute.total_requests += 1;
      existingRoute.visitors_count += visitors;
      existingRoute.blocks_total += blocksTotal;
      existingRoute.blocks_redirect += blocksRedirect;
      existingRoute.blocks_api += blocksApi;
      existingRoute.monitor_would_block += monitorWouldBlock;
      existingRoute.verified_passes += verifiedPasses;
      existingRoute.domestic_fastpath += domesticFastpath;
      existingRoute.bypass_passes += bypassPasses;
      existingRoute.callback_redeemed += callbackRedeemed;
      existingRoute.fail_open_passes += failOpenPasses;
      existingRoute.edge_errors += edgeErrors;
      existingRoute.reason_foreign += rForeign;
      existingRoute.reason_au_vpn += rAuVpn;
      existingRoute.reason_all_traffic += rAllTraffic;
      existingRoute.reason_insufficient_strength += rStrength;
      existingRoute.reason_callback_rejected += rCallback;
      existingRoute.reason_asn_unavailable += rAsnUnavail;
      existingRoute.duration_ms_sum += cleanDuration;
      if (cleanDuration > existingRoute.duration_ms_max) {
        existingRoute.duration_ms_max = cleanDuration;
      }
      existingRoute.duration_ms_count += 1;
      existingRoute.last_seen_at = nowIso;
    } else if (this.metricsRoutes.size < MAX_SDK_BUFFERED_ROUTE_KEYS || routePattern === '/*') {
      this.metricsRoutes.set(routeKey, {
        bucket_hour: bucketHour,
        route_pattern: routePattern,
        total_requests: 1,
        visitors_count: visitors,
        blocks_total: blocksTotal,
        blocks_redirect: blocksRedirect,
        blocks_api: blocksApi,
        monitor_would_block: monitorWouldBlock,
        verified_passes: verifiedPasses,
        domestic_fastpath: domesticFastpath,
        bypass_passes: bypassPasses,
        callback_redeemed: callbackRedeemed,
        fail_open_passes: failOpenPasses,
        edge_errors: edgeErrors,
        reason_foreign: rForeign,
        reason_au_vpn: rAuVpn,
        reason_all_traffic: rAllTraffic,
        reason_insufficient_strength: rStrength,
        reason_callback_rejected: rCallback,
        reason_asn_unavailable: rAsnUnavail,
        duration_ms_sum: cleanDuration,
        duration_ms_max: cleanDuration,
        duration_ms_count: 1,
        last_seen_at: nowIso,
      });
    }

    let geoKey = `${bucketHour}\0${country}`;
    if (!this.metricsGeos.has(geoKey) && this.metricsGeos.size >= MAX_SDK_BUFFERED_GEO_KEYS) {
      country = 'XX';
      geoKey = `${bucketHour}\0${country}`;
    }
    const auVpnBlocks = blocksTotal > 0 ? rAuVpn : 0;
    const existingGeo = this.metricsGeos.get(geoKey);
    if (existingGeo) {
      existingGeo.requests_total += 1;
      existingGeo.visitors_count += visitors;
      existingGeo.blocks_total += blocksTotal;
      existingGeo.monitor_would_block += monitorWouldBlock;
      existingGeo.verified_passes += verifiedPasses;
      existingGeo.domestic_fastpath += domesticFastpath;
      existingGeo.au_vpn_blocks += auVpnBlocks;
      existingGeo.fail_open_passes += failOpenPasses;
    } else if (this.metricsGeos.size < MAX_SDK_BUFFERED_GEO_KEYS || country === 'XX') {
      this.metricsGeos.set(geoKey, {
        bucket_hour: bucketHour,
        country,
        requests_total: 1,
        visitors_count: visitors,
        blocks_total: blocksTotal,
        monitor_would_block: monitorWouldBlock,
        verified_passes: verifiedPasses,
        domestic_fastpath: domesticFastpath,
        au_vpn_blocks: auVpnBlocks,
        fail_open_passes: failOpenPasses,
      });
    }

    this.metricsPendingEvents += 1;
    const nowMs = Date.now();
    const shouldFlushNow =
      this.metricsPendingEvents >= this.metricsFlushThreshold ||
      (this.metricsFlushIntervalMs > 0
        ? nowMs - this.lastMetricsFlushAtMs >= this.metricsFlushIntervalMs
        : true);

    if (shouldFlushNow) {
      const flushPromise = this.flushMetrics();
      if (waitUntil) {
        try {
          waitUntil(flushPromise);
        } catch {
          void flushPromise;
        }
      } else {
        void flushPromise;
      }
      return;
    }

    // In Node/long-lived servers, schedule a single unref'd flush timer so even low-traffic sites
    // deliver metrics reliably without keeping processes or unit tests alive.
    if (!isCloudflareWorkersRuntime() && !this.metricsFlushTimer && this.metricsFlushIntervalMs > 0) {
      const delayMs = Math.max(
        50,
        this.metricsFlushIntervalMs - Math.max(0, nowMs - this.lastMetricsFlushAtMs),
      );
      this.metricsFlushTimer = setTimeout(() => {
        this.metricsFlushTimer = null;
        void this.flushMetrics();
      }, delayMs);
      if (typeof this.metricsFlushTimer === 'object' && this.metricsFlushTimer && 'unref' in this.metricsFlushTimer) {
        (this.metricsFlushTimer as NodeJS.Timeout).unref();
      }
    }
  }

  async evaluateRequest(
    request: CloudflareIncomingRequest,
    options?: Pass23EvaluateOptions,
  ): Promise<Pass23EvaluationOutcome> {
    const startedMs = Date.now();
    const meta: EvaluationMetricMeta = {
      routePattern: '/*',
      country: 'XX',
      reason: null,
    };
    const outcome = await this.evaluateRequestInternal(request, options, meta);
    this.recordEvaluationMetric(outcome, meta, Date.now() - startedMs, options?.waitUntil);
    return outcome;
  }

  private async evaluateRequestInternal(
    request: CloudflareIncomingRequest,
    options: Pass23EvaluateOptions | undefined,
    meta: EvaluationMetricMeta,
  ): Promise<Pass23EvaluationOutcome> {
    const method = request.method.toUpperCase();
    const policy = await this.ensurePolicy(options?.waitUntil);
    const effectiveFailOpen = this.config.failOpen ?? policy?.snapshot.fail_open ?? false;
    // CRIT-10: Never auto-enable X-23Pass-Dev-* headers purely from a localhost Host header;
    // require explicit allowInsecureLocalCookie: true or allowDevHeaders: true.
    const allowDevHeaders =
      this.config.allowDevHeaders === true || this.config.allowInsecureLocalCookie === true;
    const trustedGeoProvider: TrustedGeoProvider = this.config.trustedGeoProvider ?? 'auto';
    const geo = extractClientGeo(
      request,
      allowDevHeaders,
      trustedGeoProvider,
      options?.peerIp,
      this.config.trustForwardedHeadersWithoutPeerIp === true,
      this.config.trust23PassWorkerHeaders === true,
      this.config.trustedProxyHops ?? 1,
    );
    const trustForwardedHost = options?.trustForwardedHost ?? this.config.trustForwardedHost ?? false;
    const url = resolveEffectiveRequestUrl(
      request,
      policy?.snapshot.hostname ?? null,
      trustForwardedHost,
    );
    const rawPathname = options?.rawPathname || url.pathname;
    const canonicalPath = canonicalizePathname(rawPathname);
    const rawPathHasSuspiciousSyntax =
      hasSuspiciousRawPathSyntax(rawPathname) || hasSuspiciousRawPathSyntax(url.pathname);

    // 0. Authenticated 23Pass integration probe (`GET /__23pass/callback` + signed `X-23Pass-Probe`).
    // Unauthenticated or invalid probes silently fall through with zero public fingerprinting.
    // HIGH-02: Refuse suspicious raw path syntax (traversal, encoded separators, matrix params) so
    // paths like `/admin/../__23pass/callback` never enter the probe/callback fast-path.
    if (method === 'GET' && !rawPathHasSuspiciousSyntax && canonicalPath === CALLBACK_PATH) {
      const probeRes = await this.handleSignedProbe(request, policy);
      if (probeRes) {
        meta.skip = true;
        return { action: 'respond', response: probeRes };
      }
    }

    meta.country = geo.country;

    if (!policy) {
      if (effectiveFailOpen) {
        meta.routePattern = '/*';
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
      meta.routePattern = '/*';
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
      meta.skip = true;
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
    if (!rawPathHasSuspiciousSyntax && canonicalPath === CALLBACK_PATH) {
      const callbackGeo = await this.resolveEffectiveGeo(
        geo,
        policy,
        trustedGeoProvider,
        effectiveFailOpen,
        options?.waitUntil,
      );
      meta.isCallback = true;
      meta.routePattern = CALLBACK_PATH;
      meta.country = callbackGeo.resolvedCountry;
      return {
        action: 'respond',
        response: await this.handleCallback(request, url, policy, callbackGeo, meta),
      };
    }

    // 2. Check selective route match across canonical AND uncollapsed raw/decoded path variants
    //    (defeats proxy/origin matrix-param & encoded dot-segment canonicalization discrepancies; MED-08).
    let matchedRule: ProtectedRouteRule | null = null;
    if (snap.route_strategy === 'protect_listed') {
      const protectedMatchPaths = buildProtectedRouteMatchPaths(rawPathname, canonicalPath);
      if (url.pathname !== rawPathname) {
        for (const extraPath of buildProtectedRouteMatchPaths(url.pathname)) {
          if (!protectedMatchPaths.includes(extraPath)) {
            protectedMatchPaths.push(extraPath);
          }
        }
      }
      // MED-07 (Internal Pentest #6): Inspect `?_method=` query override parameters additively
      // alongside HTTP override headers (parity with @23pass/authd and WordPress SDK).
      const queryOverrideMethods = url.searchParams.getAll('_method');
      const combinedAdditionalMethods =
        queryOverrideMethods.length > 0
          ? [...(options?.additionalMethods ?? []), ...queryOverrideMethods]
          : options?.additionalMethods;
      const effectiveMethods = collectEffectiveHttpMethods(
        method,
        request.headers,
        combinedAdditionalMethods,
      );
      const matchedRules: ProtectedRouteRule[] = [];
      const seenRules = new Set<ProtectedRouteRule>();
      for (const candidatePath of protectedMatchPaths) {
        for (const effMethod of effectiveMethods) {
          for (const rule of policy.routeMatcher.matchAll(candidatePath, effMethod)) {
            if (!seenRules.has(rule)) {
              seenRules.add(rule);
              matchedRules.push(rule);
            }
          }
        }
      }
      if (matchedRules.length === 0) {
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
      matchedRule =
        matchedRules.length === 1
          ? matchedRules[0]!
          : mergeProtectedRouteRules(matchedRules, {
              ...snap,
              allow_biometric: Boolean(snap.allow_biometric),
              biometric_only: Boolean(snap.biometric_only),
              require_medicare: Boolean(snap.require_medicare),
            });
    }
    const routeLabel = matchedRule?.pattern ?? '/*';
    meta.routePattern = routeLabel;

    // 3. Pre-compiled bypass paths & IP allowlist (O(1) per-request check).
    // Refuse bypass_paths whenever raw pathname contains traversal / encoded separators (`..`, `\`, `;`, `%2e`, `%2f`, `%5c`).
    if (!rawPathHasSuspiciousSyntax && policy.bypassMatcher.matches(canonicalPath)) {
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
    if (geo.clientIp && policy.ipAllowlist.matches(geo.clientIp)) {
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
    const ageRequireId = snap.age_require_id === true;
    const rawRequiredStrength = normalizeKycStrength(
      matchedRule?.min_identity_strength ?? snap.min_identity_strength,
      'standard',
    );
    const baseRequiredStrength: KycStrength =
      ageRequireId && rawRequiredStrength === 'lite' ? 'standard' : rawRequiredStrength;
    // HIGH-09 / HIGH-06: Honor explicit empty arrays `[]` from disjoint/conflicting overlapping
    // rules as fail-closed deny-all and normalize single-rule biometric & country invariants.
    const rawAllowedCountries: string[] = Array.isArray(matchedRule?.allowed_countries)
      ? matchedRule.allowed_countries
      : Array.isArray(snap.allowed_countries)
        ? snap.allowed_countries
        : ['AU'];
    const rawAllowBiometric: boolean =
      matchedRule?.allow_biometric !== undefined
        ? Boolean(matchedRule.allow_biometric)
        : Boolean(snap.allow_biometric);
    const rawBiometricOnly: boolean =
      matchedRule?.biometric_only !== undefined
        ? Boolean(matchedRule.biometric_only)
        : Boolean(snap.biometric_only);
    const resolvedBioPolicy = resolveSdkBiometricAndCountryPolicy({
      minIdentityStrength: baseRequiredStrength,
      allowBiometric: rawAllowBiometric,
      biometricOnly: rawBiometricOnly,
      allowedCountries: rawAllowedCountries,
    });
    const effectiveAllowBiometric: boolean = resolvedBioPolicy.allowBiometric;
    const effectiveBiometricOnly: boolean = resolvedBioPolicy.biometricOnly;
    const effectiveAllowedCountries: string[] = resolvedBioPolicy.allowedCountries;

    const { requiredScopes, requiredMinAge } = resolveEffectiveEdgeRequiredScopes(
      snap.min_age,
      matchedRule,
      ageRequireId,
      resolvedBioPolicy.minIdentityStrength,
    );
    const requiresIdForScopes = requiredScopes.some(
      (s) =>
        parseEdgeAgeScope(s) !== null ||
        s.startsWith('au_state:') ||
        s === 'bank:name_matched' ||
        s === 'au_medicare',
    );
    let effectiveRequiredStrength: KycStrength =
      requiresIdForScopes && resolvedBioPolicy.minIdentityStrength === 'lite'
        ? 'standard'
        : resolvedBioPolicy.minIdentityStrength;
    // HIGH-05 (Internal Pentest #9): Enforce supplementary Australian Medicare Card verification
    // (`au_medicare`) whenever `require_medicare` is active and ID verification or biometric is enabled.
    const effectiveRequireMedicare: boolean =
      matchedRule?.require_medicare !== undefined
        ? Boolean(matchedRule.require_medicare)
        : Boolean(snap.require_medicare);
    const medicareEligible =
      effectiveRequiredStrength !== 'lite' || effectiveAllowBiometric || effectiveBiometricOnly;
    if (effectiveRequireMedicare && medicareEligible) {
      if (!requiredScopes.includes('au_medicare')) {
        requiredScopes.push('au_medicare');
      }
      if (effectiveRequiredStrength === 'lite') {
        effectiveRequiredStrength = 'standard';
      }
    }
    const requiredHardwareKey: boolean =
      matchedRule?.require_hardware_key !== undefined
        ? Boolean(matchedRule.require_hardware_key)
        : Boolean(snap.require_hardware_key);
    const effectiveAllowedPhysicalCountries: string[] = Array.isArray(
      matchedRule?.allowed_physical_countries,
    )
      ? matchedRule.allowed_physical_countries
      : Array.isArray(snap.allowed_physical_countries)
        ? snap.allowed_physical_countries
        : ['*'];
    const hasRouteIpRangeOverride = Array.isArray(matchedRule?.allowed_ip_ranges);
    const effectiveAllowedIpRanges: string[] = hasRouteIpRangeOverride
      ? matchedRule!.allowed_ip_ranges!
      : Array.isArray(snap.allowed_ip_ranges)
        ? snap.allowed_ip_ranges
        : ['*'];
    const effectiveEmailPolicyHash: string | null =
      matchedRule?.email_policy_hash !== undefined
        ? (matchedRule.email_policy_hash ?? null)
        : (snap.email_policy_hash ?? null);

    const physicalCountryRestricted = !effectiveAllowedPhysicalCountries.includes('*');
    const ipRangeRestricted = !effectiveAllowedIpRanges.includes('*');

    // 3a. Restrictive IP / CIDR range enforcement (site default or per-route override).
    // Fails closed when client IP is missing/unparseable or when overlapping rules intersect to [].
    if (ipRangeRestricted) {
      const ipMatcher = hasRouteIpRangeOverride
        ? compileIpAllowlist(effectiveAllowedIpRanges)
        : policy.allowedIpRanges;
      const ipRangeAllowed = Boolean(
        geo.clientIp && ipMatcher && !ipMatcher.isEmpty && ipMatcher.matches(geo.clientIp),
      );
      if (!ipRangeAllowed) {
        meta.reason = 'foreign';
        if (snap.mode === 'monitor') {
          return {
            action: 'allow',
            context: {
              verified: false,
              decision: 'monitor_would_gate',
              country: geo.country,
              asn: geo.asn,
              route: routeLabel,
              ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
            },
          };
        }
        return {
          action: 'respond',
          response: new Response(
            JSON.stringify({
              error: 'ip_range_not_allowed',
              message: `Your current IP address is not within an allowed network range for this ${matchedRule ? 'route' : 'site'}.`,
            }),
            {
              status: 403,
              headers: {
                'Content-Type': 'application/json; charset=utf-8',
                'Cache-Control': 'no-store',
                'X-23Pass-Block-Reason': 'ip_range_not_allowed',
              },
            },
          ),
        };
      }
    }

    // 3b. Verified crawlers/bots allowlist (Cloudflare `request.cf.verifiedBotCategory`)
    // Only applies on `foreign_only` routes without age/identity scope, Email Filter, physical geofence,
    // IP range restriction, biometric-only, or non-AU-only / fail-closed `allowed_countries` requirements (MED-09).
    if (
      snap.allow_verified_bots &&
      effectiveGatePolicy === 'foreign_only' &&
      requiredScopes.length === 0 &&
      !effectiveEmailPolicyHash &&
      !physicalCountryRestricted &&
      !ipRangeRestricted &&
      !effectiveBiometricOnly &&
      (effectiveAllowedCountries.includes('*') || effectiveAllowedCountries.includes('AU')) &&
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

    // 3c. Authoritative Cloudflare-edge `/api/v1/geo` lookup (cached locally by `/24` or `/48` prefix).
    // Fires ONLY on matched protected routes when native `request.cf` is absent:
    //  - `'edge'` or `'auto'` (unpinned origin): verifies country + ASN authoritatively, defeating
    //    spoofed `CF-IPCountry: AU` / `X-23Pass-CF-ASN` headers on bare servers & proxies.
    //  - Pinned CDN (`'cloudflare' | 'vercel' | 'cloudfront' | 'gcp'`): enriches missing ASN only
    //    when CDN reports `AU` and `block_au_vpns` is enabled (non-AU traffic pays 0 lookups).
    const {
      resolvedCountry,
      resolvedGeoConflict,
      effectiveAsn,
      isAuVpn,
      geoLookupFailedClosed,
      edgeGeoLookupErrored,
      countryVerified,
    } = await this.resolveEffectiveGeo(
        geo,
        policy,
        trustedGeoProvider,
        effectiveFailOpen,
        options?.waitUntil,
      );
    meta.country = resolvedCountry;

    // 3d. Physical Country (IP Geo) allowlist enforcement (independent of ID/document country).
    // Default `['*']` allows all physical locations; when restricted (e.g. `['AU']` or `['AU','NZ']`),
    // require a verified geo source (`countryVerified === true`, P17-HIGH-02) so spoofed non-AU
    // CDN headers in `auto` mode can never bypass geofencing.
    const physicalCountryAllowed =
      !physicalCountryRestricted ||
      (countryVerified &&
        !resolvedGeoConflict &&
        /^[A-Z]{2}$/.test(resolvedCountry) &&
        resolvedCountry !== 'XX' &&
        effectiveAllowedPhysicalCountries.includes(resolvedCountry));
    if (!physicalCountryAllowed) {
      meta.reason = 'foreign';
      if (snap.mode === 'monitor') {
        return {
          action: 'allow',
          context: {
            verified: false,
            decision: 'monitor_would_gate',
            country: resolvedCountry,
            asn: effectiveAsn,
            route: routeLabel,
            ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
          },
        };
      }
      const allowedLabel = effectiveAllowedPhysicalCountries.join(', ');
      return {
        action: 'respond',
        response: new Response(
          JSON.stringify({
            error: 'physical_country_not_allowed',
            message: `Physical location (${resolvedCountry}) is not permitted by this ${matchedRule ? 'route' : 'site'} (allowed: ${allowedLabel || 'none'}).`,
            allowed_physical_countries: effectiveAllowedPhysicalCountries,
            country: resolvedCountry,
          }),
          {
            status: 403,
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'no-store',
              'X-23Pass-Block-Reason': 'physical_country_not_allowed',
            },
          },
        ),
      };
    }

    const latencyCheck = evaluateEdgeLatencyAnomaly({
      country: resolvedCountry,
      asn: effectiveAsn,
      edgeTcpRttMs: geo.edgeTcpRttMs,
      edgeColo: geo.edgeColo,
    });
    const edgeLatencyCtxFields = {
      ...(geo.edgeTcpRttMs !== null ? { edgeTcpRttMs: geo.edgeTcpRttMs } : {}),
      ...(geo.edgeColo !== null ? { edgeColo: geo.edgeColo } : {}),
      ...(geo.edgeTcpRttMs !== null || geo.edgeColo !== null
        ? {
            latencyAnomaly: latencyCheck.latencyAnomaly,
            ...(latencyCheck.suspectedStealthVpn ? { suspectedStealthVpn: true } : {}),
          }
        : {}),
    };
    const stealthVpnFastpathDemote =
      resolvedCountry === 'AU' && snap.block_au_vpns && latencyCheck.suspectedStealthVpn;

    // 4. Local <0.1 ms session check: Header token (`X-23Pass-Token` / `Authorization: Bearer`)
    //    or `v2pqc.` AES-256-GCM cookie (both with instant geo-jump & AU-VPN revocation!)
    const expectedIssuer = normalizeOrigin(snap.auth_origin || this.authOrigin);
    let missingScopesFromSession: string[] = [];
    let missingHardwareKeyFromSession = false;
    const evaluateVerifiedClaims = (
      claims: Pass23EdgeJwtClaims,
      decision: 'verified_cookie' | 'verified_token',
    ): Pass23EvaluationOutcome | null => {
      const isBreakGlass = isBreakGlassSessionLane(claims.kyc_lane);
      if (
        (!isInteractiveSessionLane(claims.kyc_lane) && !isBreakGlass) ||
        claims.token_use === 'sdk_action' ||
        claims.token_use === 'callback' ||
        (decision === 'verified_token' && claims.token_use !== 'session')
      ) {
        return null;
      }
      if (isClaimsRevokedByPolicy(claims, policy)) {
        return null;
      }
      const boundCountry = claims.session_country ?? claims.country;
      const boundOnAuVpn = claims.session_au_vpn === true;
      // HIGH-06 & MED-19: Treat Cloudflare Tor (`'T1'`) as a geo-jump whenever `boundCountry !== 'T1'`
      // (while allowing legitimate Tor-bound sessions to continue on Tor without infinite loops),
      // and fail closed on unpinned edge geo lookup outages.
      const jumpedGeo =
        resolvedGeoConflict ||
        (boundCountry !== 'XX' && edgeGeoLookupErrored) ||
        (boundCountry !== 'XX' && boundCountry !== 'T1' && resolvedCountry === 'T1') ||
        (boundCountry === 'T1' && resolvedCountry !== 'XX' && resolvedCountry !== 'T1') ||
        (boundCountry === 'AU'
          ? (resolvedCountry !== 'XX' && resolvedCountry !== 'AU') || (!boundOnAuVpn && isAuVpn)
          : boundCountry !== 'XX' &&
            boundCountry !== 'T1' &&
            resolvedCountry !== 'XX' &&
            resolvedCountry !== boundCountry &&
            !(resolvedCountry === 'AU' && !isAuVpn));
      if (jumpedGeo) {
        return null;
      }

      if (isBreakGlass) {
        if (
          !Array.isArray(claims.allowed_routes) ||
          claims.allowed_routes.length === 0 ||
          rawPathHasSuspiciousSyntax ||
          !compilePathMatcher(claims.allowed_routes, { caseInsensitive: true }).matches(canonicalPath)
        ) {
          return null;
        }
        if (claims.exp - claims.iat > 86_400 + 60) {
          return null;
        }
        if (claims.kyc_lane === 'break_glass_unverified') {
          // Owner-issued No-ID break-glass NEVER bypasses statutory/scoped routes (age, AU state, bank)
          if (requiredScopes.length > 0) {
            missingScopesFromSession = requiredScopes;
            return null;
          }
          return {
            action: 'allow',
            context: {
              verified: false,
              decision: 'break_glass_unverified',
              country: resolvedCountry !== 'XX' ? resolvedCountry : claims.country,
              asn: effectiveAsn,
              route: routeLabel,
              lane: 'break_glass_unverified',
              userId: claims.sub,
              ...(claims.break_glass_code ? { breakGlassCode: claims.break_glass_code } : {}),
              ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
            },
          };
        }
        // ID-verified break-glass: enforces required_scopes against actual verified ID scopes,
        // while honoring admin-authorized emergency elevation for gate_policy & route strength.
        const claimScopes = Array.isArray(claims.scopes) ? claims.scopes : [];
        const missingForRoute = findMissingEdgeScopes(claimScopes, requiredScopes);
        if (missingForRoute.length > 0) {
          missingScopesFromSession = missingForRoute;
          return null;
        }
        const claimStrength = normalizeKycStrength(claims.kyc_strength, 'standard');
        return {
          action: 'allow',
          context: {
            verified: true,
            decision: 'break_glass_id',
            country: resolvedCountry !== 'XX' ? resolvedCountry : claims.country,
            asn: effectiveAsn,
            route: routeLabel,
            lane: 'break_glass_id',
            strength: claimStrength,
            ...(claimScopes.length > 0 ? { scopes: claimScopes } : {}),
            userId: claims.sub,
            ...(claims.break_glass_code ? { breakGlassCode: claims.break_glass_code } : {}),
            ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
          },
        };
      }

      const claimStrength = inferClaimKycStrength(
        claims.kyc_strength,
        isInteractiveIdentityLane(claims.kyc_lane) ? claims.kyc_lane : 'default_id_sms',
      );
      const claimScopes = Array.isArray(claims.scopes) ? claims.scopes : [];
      const missingForRoute = findMissingEdgeScopes(claimScopes, requiredScopes);
      if (missingForRoute.length > 0) {
        missingScopesFromSession = missingForRoute;
      }
      const claimHardwareKeyVerified = claims.hwk === true;
      if (requiredHardwareKey && !claimHardwareKeyVerified) {
        missingHardwareKeyFromSession = true;
      }
      const claimCountry = (claims.country || 'AU').trim().toUpperCase();
      const countrySatisfied =
        effectiveAllowedCountries.includes('*') || effectiveAllowedCountries.includes(claimCountry);
      const emailPolicySatisfied =
        !effectiveEmailPolicyHash ||
        (effectiveEmailPolicyHash !== CONFLICTING_EMAIL_POLICY_HASH_SENTINEL &&
          claims.email_policy_hash === effectiveEmailPolicyHash);
      // HIGH-06 (Internal Pentest #9): Enforce biometric_only & allow_biometric: false against session lane.
      const laneAllowed =
        (effectiveAllowBiometric || claims.kyc_lane !== 'default_id_biometric') &&
        (!effectiveBiometricOnly || claims.kyc_lane === 'default_id_biometric');
      if (
        satisfiesIdentityStrength(claimStrength, effectiveRequiredStrength) &&
        laneAllowed &&
        (!requiredHardwareKey || claimHardwareKeyVerified) &&
        countrySatisfied &&
        emailPolicySatisfied &&
        missingForRoute.length === 0
      ) {
        return {
          action: 'allow',
          context: {
            verified: true,
            decision,
            country: resolvedCountry !== 'XX' ? resolvedCountry : claims.country,
            asn: effectiveAsn,
            route: routeLabel,
            lane: claims.kyc_lane,
            strength: claimStrength,
            ...(claimHardwareKeyVerified ? { hardwareKeyVerified: true } : {}),
            ...(claimScopes.length > 0 ? { scopes: claimScopes } : {}),
            userId: claims.sub,
            ...edgeLatencyCtxFields,
            ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
          },
        };
      }
      return null;
    };

    const headerToken = extractHeaderSessionToken(request.headers);
    if (headerToken) {
      const sealedCheck = await unsealEdgeSessionToken(headerToken.token, this.cookieSecret, {
        expectedIssuer,
        expectedAudience: snap.hostname,
      });
      if (sealedCheck.valid) {
        const outcome = evaluateVerifiedClaims(sealedCheck.claims, 'verified_token');
        if (outcome) return outcome;
      } else if (policy.jwkResolver && headerToken.token.split('.').length === 3) {
        const requirePqc = this.config.requirePqc ?? policy.jwkResolver.pqcKeys.length > 0;
        const jwtCheck = await verifyEdgeJwt(headerToken.token, policy.jwkResolver, {
          expectedIssuer,
          expectedAudience: snap.hostname,
          expectedTokenUse: 'session',
          requirePqc,
        });
        if (jwtCheck.valid) {
          const outcome = evaluateVerifiedClaims(jwtCheck.claims, 'verified_token');
          if (outcome) return outcome;
        }
      }
    }

    const allowDevSessionCookie =
      this.config.allowInsecureLocalCookie === true ||
      (url.protocol === 'http:' && isLocalHostname(url.host) && isLocalHostname(snap.hostname));
    const cookies = parseCookies(request.headers.get('Cookie'));
    const rawCookie =
      cookies.get(SESSION_COOKIE_NAME) ??
      (allowDevSessionCookie ? cookies.get(DEV_SESSION_COOKIE_NAME) : undefined);
    let revokedCookieClearHeaders: string[] = [];
    if (rawCookie) {
      const check = await unsealEdgeSessionToken(rawCookie, this.cookieSecret, {
        expectedIssuer,
        expectedAudience: snap.hostname,
      });
      if (check.valid) {
        if (isClaimsRevokedByPolicy(check.claims, policy)) {
          revokedCookieClearHeaders = buildClearSessionCookieHeaders(cookies);
        } else {
          const outcome = evaluateVerifiedClaims(check.claims, 'verified_cookie');
          if (outcome) return outcome;
        }
      }
    }

    // 5. Domestic Australian fast-path (`foreign_only` + clean AU residential IP + zero required_scopes +
    //    no active Email Filter + not biometric_only + AU accepted in allowed_countries).
    // Routes requiring age checks (e.g. `age:16+` / `age:18+`), state scopes, Email Filter,
    // biometric-only verification, or non-AU allowed_countries never skip verification (MED-05).
    // Stealth VPN / residential proxy physics anomalies (non-AU edge PoP or high edge TCP RTT for AU)
    // safely step up from silent fast-path to interactive verification without revoking already-verified sessions.
    if (
      effectiveGatePolicy === 'foreign_only' &&
      requiredScopes.length === 0 &&
      !effectiveEmailPolicyHash &&
      !effectiveBiometricOnly &&
      (effectiveAllowedCountries.includes('*') || effectiveAllowedCountries.includes('AU')) &&
      !resolvedGeoConflict &&
      resolvedCountry === 'AU' &&
      !isAuVpn &&
      !stealthVpnFastpathDemote
    ) {
      return {
        action: 'allow',
        context: {
          verified: false,
          decision: 'domestic_fastpath',
          country: 'AU',
          asn: effectiveAsn,
          route: routeLabel,
          ...edgeLatencyCtxFields,
          ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
        },
        ...(revokedCookieClearHeaders.length > 0
          ? { clearCookies: revokedCookieClearHeaders }
          : {}),
      };
    }

    const gateMetricReason: SdkMetricBlockReason =
      missingScopesFromSession.length > 0 ||
      requiredScopes.length > 0 ||
      missingHardwareKeyFromSession
        ? 'insufficient_strength'
        : effectiveGatePolicy === 'all_traffic'
          ? 'all_traffic'
          : isAuVpn || stealthVpnFastpathDemote
            ? 'au_vpn'
            : geoLookupFailedClosed
              ? 'asn_unavailable'
              : 'foreign';
    meta.reason = gateMetricReason;

    // 6. Monitor Mode: observe without blocking
    if (snap.mode === 'monitor') {
      return {
        action: 'allow',
        context: {
          verified: false,
          decision: 'monitor_would_gate',
          country: resolvedCountry,
          asn: effectiveAsn,
          route: routeLabel,
          ...edgeLatencyCtxFields,
          ...(effectiveFailOpen ? { failOpenState: 'standby' as const } : {}),
        },
        ...(revokedCookieClearHeaders.length > 0
          ? { clearCookies: revokedCookieClearHeaders }
          : {}),
      };
    }

    // 7. Enforce: method-aware redirect (GET browser nav) vs JSON 401/403 (API/POST/XHR)
    const verifyParams = new URLSearchParams({
      return_to: url.toString(),
      site_key: snap.site_key,
    });
    if (resolvedCountry && resolvedCountry !== 'XX') verifyParams.set('country', resolvedCountry);
    if (requiredScopes.length > 0) {
      verifyParams.set('required_scopes', requiredScopes.join(','));
    }
    if (requiredHardwareKey) {
      verifyParams.set('require_hwk', '1');
    }
    verifyParams.set(
      'reason',
      missingScopesFromSession.length > 0 || requiredScopes.length > 0
        ? 'scope_required'
        : effectiveGatePolicy === 'all_traffic'
          ? 'all_traffic'
          : isAuVpn || stealthVpnFastpathDemote
            ? 'au_vpn'
            : geoLookupFailedClosed
              ? 'geo_unverified'
              : 'foreign_ip',
    );
    const verifyUrl = `${normalizeOrigin(snap.auth_origin || this.authOrigin)}/verify?${verifyParams.toString()}`;

    const unauthAction = matchedRule?.unauth_action ?? 'auto';
    const shouldRedirect =
      unauthAction === 'redirect' ||
      (unauthAction === 'auto' && isBrowserNavigationRequest(request.headers, method));

    if (shouldRedirect) {
      // Bind browser `/verify` redirect to a short-lived HMAC-signed HttpOnly state cookie AND
      // include SHA-256(nonce) as `cb_state_hash` in the `/verify` query string (MED-11).
      // Use SameSite=None; Secure on HTTPS so cross-site POST form handoffs from auth.23pass.com
      // carry the state cookie consistently across Chrome, Firefox, and Safari.
      const cbStateValue = await signCallbackStateCookie(this.cookieSecret, snap.hostname);
      const cbStateNonce = cbStateValue.split('.')[1]!;
      const cbStateHash = await computeCallbackStateHash(cbStateNonce);
      const redirectVerifyParams = new URLSearchParams(verifyParams);
      redirectVerifyParams.set('cb_state_hash', cbStateHash);
      const redirectVerifyUrl = `${normalizeOrigin(snap.auth_origin || this.authOrigin)}/verify?${redirectVerifyParams.toString()}`;

      const headers = new Headers({
        Location: redirectVerifyUrl,
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
        'Content-Security-Policy': "frame-ancestors 'none'",
      });
      for (const clearCookie of revokedCookieClearHeaders) {
        headers.append('Set-Cookie', clearCookie);
      }
      const stateCookieName = allowDevSessionCookie
        ? DEV_CALLBACK_STATE_COOKIE
        : PROD_CALLBACK_STATE_COOKIE;
      const stateCookieAttrs = [
        `${stateCookieName}=${cbStateValue}`,
        'Path=/',
        `Max-Age=${CALLBACK_STATE_TTL_SECONDS}`,
        'HttpOnly',
        allowDevSessionCookie ? 'SameSite=Lax' : 'SameSite=None',
        ...(allowDevSessionCookie ? [] : ['Secure']),
      ].join('; ');
      headers.append('Set-Cookie', stateCookieAttrs);
      return {
        action: 'respond',
        response: new Response(null, {
          status: 302,
          headers,
        }),
      };
    }

    const status = unauthAction === 'block_403' ? 403 : 401;
    const denyHeaders = new Headers({ 'Cache-Control': 'no-store' });
    for (const clearCookie of revokedCookieClearHeaders) {
      denyHeaders.append('Set-Cookie', clearCookie);
    }
    return {
      action: 'respond',
      response: Response.json(
        {
          error:
            missingHardwareKeyFromSession
              ? '23pass_hardware_key_required'
              : missingScopesFromSession.length > 0
                ? '23pass_scope_required'
                : '23pass_verification_required',
          message:
            missingHardwareKeyFromSession
              ? 'A verified Physical Security Key (FIDO2 USB/NFC) is required for this endpoint.'
              : missingScopesFromSession.length > 0
                ? `23Pass verification with scope(s) ${missingScopesFromSession.join(', ')} is required for this endpoint.`
                : '23Pass Australian identity verification is required for this endpoint.',
          ...(requiredHardwareKey ? { require_hardware_key: true } : {}),
          ...(requiredScopes.length > 0 ? { required_scopes: requiredScopes } : {}),
          ...(requiredMinAge !== null ? { required_min_age: requiredMinAge } : {}),
          ...(missingScopesFromSession.length > 0
            ? { missing_scopes: missingScopesFromSession }
            : {}),
          verify_url: verifyUrl,
          route: routeLabel,
        },
        {
          status,
          headers: denyHeaders,
        },
      ),
    };
  }
}

interface CachedGuardEntry {
  guard: Pass23Guard;
  fetchImpl?: typeof fetch;
  fallbackPolicy?: Pass23FallbackPolicy;
  replayStore?: Pass23ReplayStore;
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
    config.actionSessionTtlSeconds ?? null,
    config.failOpen ?? null,
    config.policySyncIntervalMs ?? null,
    config.policyFetchTimeoutMs ?? null,
    config.localOnly ?? false,
    config.allowInsecureLocalCookie ?? false,
    config.allowDevHeaders ?? false,
    config.trustForwardedHost ?? false,
    String(config.trustForwardedHeadersWithoutPeerIp ?? ''),
    config.trustedProxyHops ?? 1,
    String(config.requireCallbackState ?? ''),
    config.trustedGeoProvider ?? 'auto',
    config.trust23PassWorkerHeaders ?? false,
    config.geoLookup ?? true,
    config.failClosedOnGeoLookupError ?? false,
    config.geoLookupTimeoutMs ?? null,
    config.geoCacheTtlMs ?? null,
    config.geoCacheMaxEntries ?? null,
    config.requirePqc ?? null,
    config.reportMetrics ?? true,
    config.metricsFlushIntervalMs ?? null,
    config.metricsFlushThreshold ?? null,
    config.metricsFetchTimeoutMs ?? null,
    config.fallbackPolicy?.hostname ?? '',
  ]);
  const existing = cache.get(key);
  if (
    existing &&
    existing.fetchImpl === config.fetchImpl &&
    existing.fallbackPolicy === config.fallbackPolicy &&
    existing.replayStore === config.replayStore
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
    replayStore: config.replayStore,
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

export interface CloudflareWorkerHandler<Env = Record<string, unknown>> {
  fetch(
    request: CloudflareIncomingRequest,
    env: Env,
    ctx: CloudflareExecutionContextLike,
  ): Promise<Response>;
}

export interface Pass23CloudflarePagesData {
  pass23?: Pass23RequestContext;
  [key: string]: unknown;
}

export type CloudflarePagesMiddleware<Env = Record<string, unknown>> = (
  context: CloudflarePagesContextLike<Env>,
) => Promise<Response>;

export type Pass23NextRequestLike = CloudflareIncomingRequest & { ip?: string };

export interface Pass23NextFetchEventLike {
  waitUntil?: (promise: Promise<unknown>) => void;
}

export type Pass23NextMiddleware = (
  request: Pass23NextRequestLike,
  event?: Pass23NextFetchEventLike,
) => Promise<Response | undefined>;

/** Convenience `Variables` interface for typed Hono apps (`new Hono<{ Variables: Pass23HonoVariables }>()`). */
export interface Pass23HonoVariables {
  pass23: Pass23RequestContext;
}

export interface Pass23HonoContextLike<Env = unknown> {
  env?: Env;
  req: { raw: CloudflareIncomingRequest };
  set?: (key: never, value: never) => void;
  header?: (name: string, value: string, opts?: { append?: boolean }) => void;
  executionCtx?: CloudflareExecutionContextLike;
}

export type Pass23HonoConfigResolver<Env = unknown> = (c: {
  env: Env;
  req: { raw: CloudflareIncomingRequest };
}) => Pass23MiddlewareConfig;

export type Pass23HonoMiddleware<Env = unknown> = (
  c: Pass23HonoContextLike<Env>,
  next: () => Promise<void>,
) => Promise<Response | void>;

export interface Pass23ExpressRequestLike {
  method?: string;
  originalUrl?: string;
  url?: string;
  protocol?: string;
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  ip?: string;
  socket?: { remoteAddress?: string };
  connection?: { remoteAddress?: string };
  on?: (event: string, listener: (...args: unknown[]) => void) => unknown;
  removeListener?: (event: string, listener: (...args: unknown[]) => void) => unknown;
  destroy?: () => unknown;
  pass23?: Pass23RequestContext;
}

export interface Pass23ExpressResponseLike {
  statusCode: number;
  getHeader?(name: string): number | string | string[] | undefined;
  setHeader(name: string, value: string | string[]): void;
  end(body?: string): void;
}

export type Pass23ExpressNextFunction = (err?: unknown) => void;

export type Pass23ExpressMiddleware = (
  req: Pass23ExpressRequestLike,
  res: Pass23ExpressResponseLike,
  next: Pass23ExpressNextFunction,
) => Promise<void>;

declare global {
  namespace Express {
    interface Request {
      /** Verified 23Pass Route Guard context populated by `createExpressMiddleware()`. */
      pass23?: Pass23RequestContext;
    }
  }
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
): CloudflareWorkerHandler<Env> {
  const guardCache = new Map<string, CachedGuardEntry>();
  const upstreamFetch = options.fetchImpl ?? defaultFetch;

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

      // HIGH-23 / MED-19: Unconditionally strip ALL incoming X-23Pass-* headers before calling
      // onAllow or forwarding upstream so client-spoofed context headers can never reach origins.
      const headers = new Headers(request.headers);
      const toStrip: string[] = [];
      headers.forEach((_val, key) => {
        if (key.toLowerCase().startsWith('x-23pass-')) {
          toStrip.push(key);
        }
      });
      for (const key of toStrip) {
        headers.delete(key);
      }

      if (options.onAllow) {
        const sanitizedReq = new Request(request, { headers }) as CloudflareIncomingRequest;
        if (request.cf !== undefined && sanitizedReq.cf === undefined) {
          try {
            Object.defineProperty(sanitizedReq, 'cf', {
              value: request.cf,
              enumerable: true,
              configurable: true,
            });
          } catch {
            // Best-effort preservation of Cloudflare request.cf metadata on cloned Request
          }
        }
        const res = await options.onAllow(sanitizedReq, env, ctx, result.context);
        return appendClearCookiesToResponse(res, result.clearCookies);
      }

      if (options.forwardContextHeaders) {
        headers.set(PASS23_HEADERS.VERIFIED, result.context.verified ? '1' : '0');
        headers.set(PASS23_HEADERS.DECISION, result.context.decision);
        headers.set(PASS23_HEADERS.COUNTRY, result.context.country);
        headers.set(PASS23_HEADERS.ROUTE, result.context.route);
        if (result.context.userId) headers.set(PASS23_HEADERS.USER_ID, result.context.userId);
        if (result.context.lane) headers.set(PASS23_HEADERS.LANE, result.context.lane);
        if (result.context.strength) headers.set(PASS23_HEADERS.STRENGTH, result.context.strength);
        if (result.context.hardwareKeyVerified) headers.set(PASS23_HEADERS.HARDWARE_KEY, '1');
        if (result.context.breakGlassCode) {
          headers.set(PASS23_HEADERS.BREAK_GLASS_CODE, result.context.breakGlassCode);
        }
        if (result.context.decision === 'monitor_would_gate') {
          headers.set(PASS23_HEADERS.MONITOR_WOULD_GATE, '1');
        }
        if (typeof result.context.edgeTcpRttMs === 'number') {
          headers.set(PASS23_HEADERS.EDGE_RTT, String(result.context.edgeTcpRttMs));
        }
        if (result.context.edgeColo) {
          headers.set(PASS23_HEADERS.EDGE_COLO, result.context.edgeColo);
        }
        if (result.context.latencyAnomaly) {
          headers.set(PASS23_HEADERS.LATENCY_ANOMALY, result.context.latencyAnomaly);
        }
        if (result.context.failOpenState) {
          headers.set(PASS23_HEADERS.FAIL_OPEN, result.context.failOpenState);
        }
        if (result.context.failOpenReason) {
          headers.set(PASS23_HEADERS.FAIL_OPEN_REASON, result.context.failOpenReason);
        }
      }

      const res = await upstreamFetch(new Request(request, { headers }));
      return appendClearCookiesToResponse(res, result.clearCookies);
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
): CloudflarePagesMiddleware<Env> {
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
    const res = await context.next();
    return appendClearCookiesToResponse(res, result.clearCookies);
  };
}

/**
 * Drop-in Next.js `middleware.ts` adapter (works on both Node.js and Edge runtimes).
 */
export function createNextMiddleware(config: Pass23MiddlewareConfig): Pass23NextMiddleware {
  const guard = new Pass23Guard(config);
  return async function pass23NextMiddleware(
    request: Pass23NextRequestLike,
    event?: Pass23NextFetchEventLike,
  ): Promise<Response | undefined> {
    const waitUntil =
      event && typeof event.waitUntil === 'function'
        ? (promise: Promise<unknown>) => event.waitUntil!(promise)
        : undefined;
    const peerIp =
      typeof request.ip === 'string' && request.ip.trim().length > 0
        ? request.ip.trim()
        : undefined;
    const result = await guard.evaluateRequest(request, { waitUntil, peerIp });
    if (result.action === 'respond') {
      return result.response;
    }
    if (result.clearCookies && result.clearCookies.length > 0) {
      const headers = new Headers({ 'x-middleware-next': '1' });
      for (const clearCookie of result.clearCookies) {
        headers.append('Set-Cookie', clearCookie);
      }
      return new Response(null, { status: 200, headers });
    }
    return undefined;
  };
}

/**
 * Extracts unnormalized raw request target (path+query without fragment) and raw pathname
 * from Node `IncomingMessage.url` / Express `req.originalUrl` purely via string slicing
 * (NO `new URL()`, preserving `..`, `\`, matrix params, and percent-encoding for MED-08/HIGH-13).
 * Strips leading RFC 9112 absolute-form `http(s)://authority` prefixes (case-insensitive).
 */
function extractRawRequestTarget(rawUrl: string): {
  rawPathAndQuery: string;
  rawPathname: string;
} {
  let target = rawUrl;
  const schemeMatch = /^https?:\/\//i.exec(target);
  if (schemeMatch) {
    const afterScheme = target.slice(schemeMatch[0].length);
    const delimIdx = afterScheme.search(/[\\/?#]/);
    if (delimIdx === -1) {
      target = '/';
    } else {
      const rest = afterScheme.slice(delimIdx);
      target = rest.startsWith('/') ? rest : `/${rest}`;
    }
  } else if (!target.startsWith('/')) {
    target = `/${target}`;
  }
  const hashIdx = target.indexOf('#');
  const rawPathAndQuery = (hashIdx >= 0 ? target.slice(0, hashIdx) : target) || '/';
  const queryIdx = rawPathAndQuery.indexOf('?');
  const rawPathname = (queryIdx >= 0 ? rawPathAndQuery.slice(0, queryIdx) : rawPathAndQuery) || '/';
  return { rawPathAndQuery, rawPathname };
}

/**
 * Drop-in Hono middleware adapter (`app.use('*', createHonoMiddleware({ ... }))`).
 * Works on Cloudflare Workers (pass a `(c) => ({ siteKey: c.env.PASS23_SITE_KEY, ... })` factory
 * and `c.executionCtx.waitUntil` is wired automatically), Node.js, Bun, and Deno.
 */
export function createHonoMiddleware<Env = unknown>(
  configOrResolver: Pass23MiddlewareConfig | Pass23HonoConfigResolver<Env>,
): Pass23HonoMiddleware<Env> {
  const staticGuard =
    typeof configOrResolver === 'function' ? null : new Pass23Guard(configOrResolver);
  const guardCache = typeof configOrResolver === 'function' ? new Map<string, CachedGuardEntry>() : null;

  return async function pass23HonoMiddleware(
    c: Pass23HonoContextLike<Env>,
    next: () => Promise<void>,
  ): Promise<Response | void> {
    const guard =
      staticGuard ??
      getOrCreateCachedGuard(
        guardCache!,
        (configOrResolver as Pass23HonoConfigResolver<Env>)({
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
    const envIncoming = (
      c.env as { incoming?: { url?: string; socket?: { remoteAddress?: string } } } | undefined
    )?.incoming;
    const peerIp =
      typeof envIncoming?.socket?.remoteAddress === 'string'
        ? envIncoming.socket.remoteAddress
        : undefined;
    // HIGH-07 / HIGH-13: Extract raw unnormalized pathname from Node `IncomingMessage.url`
    // (stripping RFC 9112 absolute-form `http(s)://authority` and `?`/`#` without `new URL()`)
    // before WHATWG `new Request()` normalization collapses dot-segments / percent-encoded traversal.
    const rawPathname =
      typeof envIncoming?.url === 'string' && envIncoming.url.length > 0
        ? extractRawRequestTarget(envIncoming.url).rawPathname
        : undefined;
    const result = await guard.evaluateRequest(c.req.raw, { waitUntil, peerIp, rawPathname });
    if (result.action === 'respond') {
      return result.response;
    }
    if (typeof c.set === 'function') {
      (c.set as (key: string, value: unknown) => void)('pass23', result.context);
    }
    if (result.clearCookies && result.clearCookies.length > 0 && typeof c.header === 'function') {
      for (const clearCookie of result.clearCookies) {
        c.header('Set-Cookie', clearCookie, { append: true });
      }
    }
    await next();
  };
}

/**
 * Drop-in Express / Connect middleware adapter (`app.use(createExpressMiddleware({ ... }))`).
 */
export function createExpressMiddleware(config: Pass23MiddlewareConfig): Pass23ExpressMiddleware {
  const guard = new Pass23Guard(config);
  return async function pass23ExpressMiddleware(
    req: Pass23ExpressRequestLike,
    res: Pass23ExpressResponseLike,
    next: Pass23ExpressNextFunction,
  ): Promise<void> {
    try {
      // CRIT-10: Never trust raw x-forwarded-host / x-forwarded-proto directly here;
      // build webReq from `req.headers['host']` and `req.protocol` so `resolveEffectiveRequestUrl`
      // enforces `trustForwardedHost` safely.
      const rawHostHeader = req.headers['host'];
      const hostCandidate = (
        Array.isArray(rawHostHeader) ? (rawHostHeader[0] ?? '') : (rawHostHeader ?? '')
      ).trim();
      const host = isSafeHostHeader(hostCandidate) ? hostCandidate : 'localhost';
      const rawProto = (req.protocol ?? 'https').trim().toLowerCase();
      const proto = rawProto === 'http' || rawProto === 'https' ? rawProto : 'https';
      const reqPath = req.originalUrl || req.url || '/';
      const { rawPathAndQuery, rawPathname: pathnameOnly } = extractRawRequestTarget(reqPath);
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v);
        else if (Array.isArray(v) && v.length > 0) headers.set(k, v.join(', '));
      }
      const method = (req.method ?? 'GET').toUpperCase();
      let body: string | undefined;
      // Only serialize/read request body on the dedicated /__23pass/callback endpoint (never on normal app POSTs
      // or suspicious raw traversal paths — P17-LOW-12).
      if (
        method === 'POST' &&
        !hasSuspiciousRawPathSyntax(pathnameOnly) &&
        canonicalizePathname(pathnameOnly) === CALLBACK_PATH
      ) {
        if (req.body && typeof req.body === 'object' && !(req.body instanceof Uint8Array)) {
          const incomingContentType = (headers.get('content-type') ?? '').toLowerCase();
          if (incomingContentType.includes('application/json')) {
            const serialized = JSON.stringify(req.body);
            if (new TextEncoder().encode(serialized).byteLength > MAX_CALLBACK_BODY_BYTES) {
              res.statusCode = 413;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ error: 'Callback request body exceeds 64 KiB limit' }));
              return;
            }
            body = serialized;
            headers.set('content-type', 'application/json');
          } else {
            // Preserve form-encoded Content-Type (e.g. from express.urlencoded()) so cross-site
            // HTML form POSTs can NEVER masquerade as application/json to bypass callback state CSRF checks (MED-07).
            const params = new URLSearchParams();
            for (const [k, v] of Object.entries(req.body as Record<string, unknown>)) {
              if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
                params.append(k, String(v));
              } else if (Array.isArray(v)) {
                for (const item of v) {
                  if (
                    typeof item === 'string' ||
                    typeof item === 'number' ||
                    typeof item === 'boolean'
                  ) {
                    params.append(k, String(item));
                  }
                }
              }
            }
            const serialized = params.toString();
            if (new TextEncoder().encode(serialized).byteLength > MAX_CALLBACK_BODY_BYTES) {
              res.statusCode = 413;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ error: 'Callback request body exceeds 64 KiB limit' }));
              return;
            }
            body = serialized;
            headers.set('content-type', 'application/x-www-form-urlencoded');
          }
        } else if (typeof req.body === 'string') {
          if (new TextEncoder().encode(req.body).byteLength > MAX_CALLBACK_BODY_BYTES) {
            res.statusCode = 413;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'Callback request body exceeds 64 KiB limit' }));
            return;
          }
          body = req.body;
        } else if (req.body instanceof Uint8Array) {
          if (req.body.byteLength > MAX_CALLBACK_BODY_BYTES) {
            res.statusCode = 413;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'Callback request body exceeds 64 KiB limit' }));
            return;
          }
          body = new TextDecoder().decode(req.body);
        } else if (req.body === undefined && typeof req.on === 'function') {
          // INFO-01 (Internal Pentest #11): Allow mounting createExpressMiddleware AHEAD of
          // express.urlencoded()/express.json() by reading the bounded callback stream directly.
          const declaredLen = Number(headers.get('content-length') ?? '');
          if (Number.isFinite(declaredLen) && declaredLen > MAX_CALLBACK_BODY_BYTES) {
            res.statusCode = 413;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'Callback request body exceeds 64 KiB limit' }));
            return;
          }
          const rawRead = await new Promise<{ ok: true; text: string } | { ok: false; status: number }>((resolve) => {
            const chunks: Uint8Array[] = [];
            let total = 0;
            let settled = false;
            const cleanup = () => {
              req.removeListener?.('data', onData);
              req.removeListener?.('end', onEnd);
              req.removeListener?.('error', onErr);
            };
            const finish = (outcome: { ok: true; text: string } | { ok: false; status: number }) => {
              if (settled) return;
              settled = true;
              cleanup();
              resolve(outcome);
            };
            const onData = (chunk: unknown) => {
              const bytes =
                chunk instanceof Uint8Array
                  ? chunk
                  : new TextEncoder().encode(typeof chunk === 'string' ? chunk : String(chunk ?? ''));
              total += bytes.byteLength;
              if (total > MAX_CALLBACK_BODY_BYTES) {
                finish({ ok: false, status: 413 });
                return;
              }
              chunks.push(bytes);
            };
            const onEnd = () => {
              const merged = new Uint8Array(total);
              let offset = 0;
              for (const c of chunks) {
                merged.set(c, offset);
                offset += c.byteLength;
              }
              finish({ ok: true, text: new TextDecoder().decode(merged) });
            };
            const onErr = () => finish({ ok: false, status: 400 });
            req.on!('data', onData);
            req.on!('end', onEnd);
            req.on!('error', onErr);
          });
          if (!rawRead.ok) {
            res.statusCode = rawRead.status;
            res.setHeader('Content-Type', 'application/json');
            res.end(
              JSON.stringify({
                error:
                  rawRead.status === 413
                    ? 'Callback request body exceeds 64 KiB limit'
                    : 'Failed to read callback request body',
              }),
            );
            return;
          }
          body = rawRead.text;
        }
      }
      let webReq: Request;
      try {
        webReq = new Request(`${proto}://${host}${rawPathAndQuery}`, {
          method,
          headers,
          ...(body ? { body } : {}),
        });
      } catch {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Invalid request host or URL' }));
        return;
      }
      const peerIp = req.socket?.remoteAddress ?? req.connection?.remoteAddress ?? req.ip;
      const result = await guard.evaluateRequest(webReq, {
        peerIp,
        rawPathname: pathnameOnly,
      });
      if (result.action === 'respond') {
        res.statusCode = result.response.status;
        const setCookies =
          typeof result.response.headers.getSetCookie === 'function'
            ? result.response.headers.getSetCookie()
            : [];
        result.response.headers.forEach((value, key) => {
          if (key.toLowerCase() === 'set-cookie' && setCookies.length > 0) return;
          res.setHeader(key, value);
        });
        if (setCookies.length > 0) {
          res.setHeader('set-cookie', setCookies);
        }
        const text = await result.response.text();
        res.end(text);
        return;
      }
      if (result.clearCookies && result.clearCookies.length > 0) {
        const existingSetCookie =
          typeof res.getHeader === 'function' ? res.getHeader('set-cookie') : undefined;
        const mergedSetCookies: string[] = Array.isArray(existingSetCookie)
          ? existingSetCookie.map((v) => String(v))
          : existingSetCookie !== undefined
            ? [String(existingSetCookie)]
            : [];
        mergedSetCookies.push(...result.clearCookies);
        res.setHeader('set-cookie', mergedSetCookies);
      }
      req.pass23 = result.context;
      next();
    } catch (err) {
      next(err);
    }
  };
}
