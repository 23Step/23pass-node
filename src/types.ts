export type GatePolicy = 'foreign_only' | 'all_traffic';
export type RouteStrategy = 'protect_listed' | 'protect_all';
export type HttpMethod = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS';
export type UnauthAction = 'auto' | 'redirect' | 'json_401' | 'block_403';
export type KycStrength = 'lite' | 'standard' | 'strong';
export type RecordsMatchStatus = 'none' | 'no_match' | 'close_match' | 'match';
export type TenantMode = 'enforce' | 'monitor';
export type TenantStatus = 'active' | 'disabled';

export type IdentityLane =
  | 'default_id_sms'
  | 'default_id_bank'
  | 'default_id_biometric'
  | 'lite_sms'
  | 'lite_bank'
  | 'strong_id_sms_bank';

export type SdkVerificationLane =
  | IdentityLane
  | 'domestic_fastpath'
  | 'monitor_pass'
  | 'break_glass_id'
  | 'break_glass_unverified';

export interface ProtectedRouteRule {
  pattern: string;
  methods?: HttpMethod[];
  gate_policy?: GatePolicy;
  min_identity_strength?: KycStrength;
  /** Optional per-route requirement for a verified non-exportable physical security key (FIDO2 / AAL3). */
  require_hardware_key?: boolean;
  /** Optional per-route requirement for supplementary Australian Medicare Card verification (`au_medicare`). */
  require_medicare?: boolean;
  /** Optional per-route opt-in enabling Biometric ID + 3D Face mode. */
  allow_biometric?: boolean;
  /** When true, turns off AU SMS/Bank rails on this route and runs Biometric ID + Face only. */
  biometric_only?: boolean;
  /** Optional per-route accepted ID/document ISO-2 country filter (`['AU']`, `['*']`, or specific ISO-2 codes). */
  allowed_countries?: string[];
  /** Optional per-route allowed physical/IP location ISO-2 country filter (`['*']` Any Country default, `['AU']`, or specific ISO-2 codes). */
  allowed_physical_countries?: string[];
  /** Optional per-route restrictive IP/CIDR range filter (`['*']` Any IP default, or explicit IPv4/IPv6 CIDR list). */
  allowed_ip_ranges?: string[];
  /** Non-PII SHA-256 digest of the route's active Email Filter policy (if configured). */
  email_policy_hash?: string | null;
  /** Optional per-route minimum age override (`1..120`, `null` = explicitly disable site age gate, `undefined` = inherit). */
  min_age?: number | null;
  /** Optional non-PII identity scopes required for this route (e.g. `age:16+`, `age:18+`, `age:21+`, `age:25+`, `au_state:NSW`). */
  required_scopes?: string[];
  unauth_action?: UnauthAction;
}

export interface Pass23EdgeJwtClaims {
  iss: string;
  sub: string;
  aud: string;
  exp: number;
  iat: number;
  jti: string;
  kyc_verified: boolean;
  kyc_lane: SdkVerificationLane;
  kyc_strength?: KycStrength;
  /** Official records match status (`none` | `no_match` | `close_match` | `match`). */
  records_match_status?: RecordsMatchStatus;
  /** True strictly when authenticated via a verified non-exportable physical security key (FIDO2 USB/NFC). */
  hwk?: boolean;
  /** Non-PII granted identity scopes sealed into the local session cookie. */
  scopes?: string[];
  /** Hard session cookie TTL cap in seconds (required for break-glass passes, 60..86400). */
  session_max_age?: number;
  /** Route patterns authorized by a break-glass pass (e.g. `['/admin/*']`). */
  allowed_routes?: string[];
  /** Human-readable break-glass pass code (e.g. `BG-7K4M-9X2P`). */
  break_glass_code?: string;
  country: string;
  /** Non-PII SHA-256 digest of the site's active Email Filter policy satisfied when minting this token. */
  email_policy_hash?: string;
  /** True when an OTP-verified email satisfied the target Email Filter policy on this handoff. */
  email_verified?: boolean;
  /** ISO-2 country where the local session cookie was sealed at `/__23pass/callback` (e.g. `AU`, `PL`). */
  session_country?: string;
  /** True if the session cookie was verified while connected via an AU commercial VPN ASN. */
  session_au_vpn?: boolean;
  /** Optional 43-char base64url SHA-256 digest binding a Route Guard callback token to the browser state cookie (MED-11). */
  cb_state_hash?: string;
  /** True when minted from a recovery-restricted `disallowDashboardLogin` portal session (HIGH-04). */
  ddl?: boolean;
  token_use?: 'session' | 'callback' | 'sdk_action';
}

export interface SdkPolicySnapshot {
  version: number;
  site_key: string;
  hostname: string;
  display_name: string;
  status: TenantStatus;
  mode: TenantMode;
  route_strategy: RouteStrategy;
  protected_routes: ProtectedRouteRule[];
  gate_policy: GatePolicy;
  min_identity_strength: KycStrength;
  /** When true, routes require a verified non-exportable physical security key (`hwk: true`). */
  require_hardware_key?: boolean;
  /** When true (and ID verification or biometric is active), routes require `au_medicare` scope. */
  require_medicare?: boolean;
  allow_biometric?: boolean;
  biometric_only?: boolean;
  /** Site-level accepted ID/document ISO-2 country filter (`['AU']` default, `['*']` Global, or ISO-2 allowlist). */
  allowed_countries?: string[];
  /** Site-level allowed physical/IP location ISO-2 country filter (`['*']` Any Country default, `['AU']`, or ISO-2 allowlist). */
  allowed_physical_countries?: string[];
  /** Site-level restrictive IP/CIDR range filter (`['*']` Any IP default, or explicit IPv4/IPv6 CIDR list). */
  allowed_ip_ranges?: string[];
  /** Non-PII SHA-256 digest of the site's active Email Filter policy (null when off). */
  email_policy_hash?: string | null;
  /** Optional site-level default minimum age (`1..120`, or `null` when disabled). */
  min_age?: number | null;
  /** When true, Lite (SMS/Bank) mode is disabled and age checks strictly require Photo ID (`age:<N>+`). */
  age_require_id?: boolean;
  session_ttl_days: number;
  block_au_vpns: boolean;
  allow_verified_bots: boolean;
  fail_open: boolean;
  allowed_bot_categories: string[];
  bypass_paths: string[];
  ip_allowlist: string[];
  auth_origin: string;
  entitlements?: Record<string, unknown>;
  jwks: {
    keys: Array<Record<string, unknown>>;
  };
  au_vpn_asns: number[];
  /** Stateless HMAC token minted by `GET /api/v1/policy` for Cloudflare Edge `POST /api/v1/geo` lookups. */
  geo_token?: string;
  /** Per-site active user session revocations (`user_id -> revoked_at` Unix seconds). */
  revoked_users?: Record<string, number>;
  updated_at: string;
}

export interface SdkGeoLookupResponse {
  prefix: string;
  country: string;
  asn: number | null;
  is_au_vpn: boolean;
  is_private?: boolean;
  source?: string;
  db_updated_at?: string;
}

export interface SdkVerifyTokenResponse {
  valid: boolean;
  error?: string;
  code?: string;
  tenant_hostname?: string;
  site_key?: string;
  user_id?: string;
  country?: string;
  kyc_verified?: boolean;
  kyc_lane?: SdkVerificationLane;
  kyc_strength?: KycStrength;
  records_match_status?: RecordsMatchStatus;
  hardware_key_verified?: boolean;
  email_verified?: boolean;
  email_policy_hash?: string;
  scopes?: string[];
  missing_scopes?: string[];
  session_max_age?: number;
  allowed_routes?: string[];
  break_glass_code?: string;
  cb_state_hash?: string;
  token_use?: 'session' | 'callback' | 'sdk_action';
  jti?: string;
  issued_at?: string;
  expires_at?: string;
  /** Mirrors the site's Dashboard Fail-Open setting (default true in Monitor onboarding, false on Enforce). */
  fail_open?: boolean;
}

const VALID_METHODS = new Set<HttpMethod>([
  'GET',
  'HEAD',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
]);
const VALID_UNAUTH_ACTIONS = new Set<UnauthAction>(['auto', 'redirect', 'json_401', 'block_403']);
const VALID_GATE_POLICIES = new Set<GatePolicy>(['foreign_only', 'all_traffic']);
const VALID_STRENGTHS = new Set<KycStrength>(['lite', 'standard', 'strong']);

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function isStringArray(val: unknown): val is string[] {
  return Array.isArray(val) && val.every((item) => typeof item === 'string');
}

function parseProtectedRouteRule(raw: unknown): ProtectedRouteRule | null {
  if (!isRecord(raw)) return null;
  if (typeof raw.pattern !== 'string') return null;
  const trimmed = raw.pattern.trim();
  if (trimmed.length === 0 || trimmed.length > 256) return null;
  const pattern = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;

  let methods: HttpMethod[] = [];
  if (raw.methods !== undefined) {
    if (!Array.isArray(raw.methods)) return null;
    for (const m of raw.methods) {
      if (typeof m !== 'string' || !VALID_METHODS.has(m as HttpMethod)) return null;
      methods.push(m as HttpMethod);
    }
  }

  let gatePolicy: GatePolicy | undefined;
  if (raw.gate_policy !== undefined) {
    if (typeof raw.gate_policy !== 'string' || !VALID_GATE_POLICIES.has(raw.gate_policy as GatePolicy)) {
      return null;
    }
    gatePolicy = raw.gate_policy as GatePolicy;
  }

  let minIdentityStrength: KycStrength | undefined;
  if (raw.min_identity_strength !== undefined) {
    if (
      typeof raw.min_identity_strength !== 'string' ||
      !VALID_STRENGTHS.has(raw.min_identity_strength as KycStrength)
    ) {
      return null;
    }
    minIdentityStrength = raw.min_identity_strength as KycStrength;
  }

  let requireHardwareKey: boolean | undefined;
  if (raw.require_hardware_key !== undefined) {
    if (typeof raw.require_hardware_key !== 'boolean') return null;
    requireHardwareKey = raw.require_hardware_key;
  }

  let requireMedicare: boolean | undefined;
  if (raw.require_medicare !== undefined) {
    if (typeof raw.require_medicare !== 'boolean') return null;
    requireMedicare = raw.require_medicare;
  }

  let allowBiometric: boolean | undefined;
  if (raw.allow_biometric !== undefined) {
    if (typeof raw.allow_biometric !== 'boolean') return null;
    allowBiometric = raw.allow_biometric;
  }

  let biometricOnly: boolean | undefined;
  if (raw.biometric_only !== undefined) {
    if (typeof raw.biometric_only !== 'boolean') return null;
    biometricOnly = raw.biometric_only;
  }

  let allowedCountries: string[] | undefined;
  if (raw.allowed_countries !== undefined) {
    if (!isStringArray(raw.allowed_countries) || raw.allowed_countries.length > 250) {
      return null;
    }
    const cleanCountries = raw.allowed_countries
      .map((c) => c.trim().toUpperCase())
      .filter((c) => c === '*' || /^[A-Z]{2}$/.test(c));
    // LOW-06 (Internal Pentest #7): Preserve explicit empty arrays as [] (fail-closed deny-all)
    // matching allowed_physical_countries and Python/WordPress SDKs.
    allowedCountries = cleanCountries.includes('*')
      ? ['*']
      : Array.from(new Set(cleanCountries));
  }

  let allowedPhysicalCountries: string[] | undefined;
  if (raw.allowed_physical_countries !== undefined) {
    if (
      !isStringArray(raw.allowed_physical_countries) ||
      raw.allowed_physical_countries.length > 250
    ) {
      return null;
    }
    const cleanPhysical = raw.allowed_physical_countries
      .map((c) => c.trim().toUpperCase())
      .filter((c) => c === '*' || /^[A-Z]{2}$/.test(c));
    // HIGH-08: Preserve explicit/unrecognized empty arrays as [] (fail-closed deny-all)
    // instead of leaving undefined (which falls back to ['*'] allow-all).
    allowedPhysicalCountries = cleanPhysical.includes('*')
      ? ['*']
      : Array.from(new Set(cleanPhysical));
  }

  let allowedIpRanges: string[] | undefined;
  if (raw.allowed_ip_ranges !== undefined) {
    if (!isStringArray(raw.allowed_ip_ranges) || raw.allowed_ip_ranges.length > 100) {
      return null;
    }
    const cleanIpRanges = raw.allowed_ip_ranges
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0 && entry.length <= 128);
    // Preserve explicit empty arrays as [] (fail-closed deny-all)
    allowedIpRanges = cleanIpRanges.includes('*')
      ? ['*']
      : Array.from(new Set(cleanIpRanges));
  }

  let emailPolicyHash: string | null | undefined;
  if (raw.email_policy_hash === null) {
    emailPolicyHash = null;
  } else if (typeof raw.email_policy_hash === 'string' && raw.email_policy_hash.trim().length > 0) {
    emailPolicyHash = raw.email_policy_hash.trim().slice(0, 64);
  }

  let minAge: number | null | undefined;
  if (raw.min_age === null) {
    minAge = null;
  } else if (raw.min_age !== undefined) {
    if (
      typeof raw.min_age !== 'number' ||
      !Number.isInteger(raw.min_age) ||
      raw.min_age < 1 ||
      raw.min_age > 120
    ) {
      return null;
    }
    minAge = raw.min_age;
  }

  let requiredScopes: string[] | undefined;
  if (raw.required_scopes !== undefined) {
    if (!Array.isArray(raw.required_scopes) || raw.required_scopes.length > 12) return null;
    const cleanScopes: string[] = [];
    for (const s of raw.required_scopes) {
      if (typeof s !== 'string') return null;
      const trimmedScope = s.trim();
      if (!/^[a-z0-9:_+-]{2,48}$/i.test(trimmedScope)) return null;
      if (!cleanScopes.includes(trimmedScope)) cleanScopes.push(trimmedScope);
    }
    if (cleanScopes.length > 0) requiredScopes = cleanScopes;
  }

  let unauthAction: UnauthAction = 'auto';
  if (raw.unauth_action !== undefined) {
    if (
      typeof raw.unauth_action !== 'string' ||
      !VALID_UNAUTH_ACTIONS.has(raw.unauth_action as UnauthAction)
    ) {
      return null;
    }
    unauthAction = raw.unauth_action as UnauthAction;
  }

  return {
    pattern,
    methods,
    ...(gatePolicy ? { gate_policy: gatePolicy } : {}),
    ...(minIdentityStrength ? { min_identity_strength: minIdentityStrength } : {}),
    ...(requireHardwareKey !== undefined ? { require_hardware_key: requireHardwareKey } : {}),
    ...(requireMedicare !== undefined ? { require_medicare: requireMedicare } : {}),
    ...(allowBiometric !== undefined ? { allow_biometric: allowBiometric } : {}),
    ...(biometricOnly !== undefined ? { biometric_only: biometricOnly } : {}),
    ...(allowedCountries ? { allowed_countries: allowedCountries } : {}),
    ...(allowedPhysicalCountries ? { allowed_physical_countries: allowedPhysicalCountries } : {}),
    ...(allowedIpRanges ? { allowed_ip_ranges: allowedIpRanges } : {}),
    ...(emailPolicyHash !== undefined ? { email_policy_hash: emailPolicyHash } : {}),
    ...(minAge !== undefined ? { min_age: minAge } : {}),
    ...(requiredScopes ? { required_scopes: requiredScopes } : {}),
    unauth_action: unauthAction,
  };
}

/**
 * P15-LOW-06: Strict canonical bare-origin validator shared by `parseSdkPolicySnapshot`,
 * `normalizeOrigin`, and `resolveApiBase` (parity with WordPress P14-LOW-08).
 */
export function validateOutboundOrigin(raw: string, label = '23Pass origin'): string {
  const rawTrimmed = raw.trim();
  let end = rawTrimmed.length;
  while (end > 0 && rawTrimmed.charCodeAt(end - 1) === 47 /* '/' */) {
    end -= 1;
  }
  const trimmed = end === rawTrimmed.length ? rawTrimmed : rawTrimmed.slice(0, end);
  if (!trimmed) {
    throw new Error(`${label} must be a valid URL`);
  }
  if (trimmed.includes('@')) {
    throw new Error(`${label} must not contain embedded credentials`);
  }
  if (/[\u0000-\u0020\u007f\\?#]/.test(trimmed)) {
    throw new Error(`${label} must be a bare origin without credentials, path, query, or fragment`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${label} must be a valid URL`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not contain embedded credentials`);
  }
  if (parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw new Error(`${label} must be a bare origin without path, query, or fragment`);
  }
  const host = parsed.hostname.toLowerCase();
  if (!host) {
    throw new Error(`${label} must include a valid hostname`);
  }
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error(`${label} must use https:// (http:// is allowed only for localhost)`);
  }
  return parsed.origin;
}

const SAFE_POLICY_HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])(?::[0-9]{1,5})?$/i;

export function isSafePolicyHostname(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 255) return false;
  if (/[\u0000-\u0020\u007f\\/@?#]/.test(trimmed)) return false;
  return SAFE_POLICY_HOSTNAME_RE.test(trimmed);
}

/**
 * Lightweight, dependency-free runtime validator for `GET /api/v1/policy` snapshots.
 */
export function parseSdkPolicySnapshot(raw: unknown): SdkPolicySnapshot | null {
  if (!isRecord(raw)) return null;

  const version = raw.version === undefined ? 1 : raw.version;
  if (typeof version !== 'number' || !Number.isInteger(version) || version < 1) return null;

  if (typeof raw.site_key !== 'string' || raw.site_key.length === 0) return null;
  if (typeof raw.hostname !== 'string' || !isSafePolicyHostname(raw.hostname)) return null;
  if (typeof raw.display_name !== 'string' || raw.display_name.length === 0) return null;
  if (raw.status !== 'active' && raw.status !== 'disabled') return null;
  if (raw.mode !== 'enforce' && raw.mode !== 'monitor') return null;
  if (raw.route_strategy !== 'protect_listed' && raw.route_strategy !== 'protect_all') return null;
  if (raw.gate_policy !== 'foreign_only' && raw.gate_policy !== 'all_traffic') return null;
  if (
    raw.min_identity_strength !== 'lite' &&
    raw.min_identity_strength !== 'standard' &&
    raw.min_identity_strength !== 'strong'
  ) {
    return null;
  }
  let minAge: number | null = null;
  if (raw.min_age !== undefined && raw.min_age !== null) {
    if (
      typeof raw.min_age !== 'number' ||
      !Number.isInteger(raw.min_age) ||
      raw.min_age < 1 ||
      raw.min_age > 120
    ) {
      return null;
    }
    minAge = raw.min_age;
  }
  if (raw.require_hardware_key !== undefined && typeof raw.require_hardware_key !== 'boolean') {
    return null;
  }
  const requireHardwareKey = raw.require_hardware_key === true;
  if (raw.require_medicare !== undefined && typeof raw.require_medicare !== 'boolean') {
    return null;
  }
  const requireMedicare = raw.require_medicare === true;
  const allowBiometric = raw.allow_biometric === true;
  const biometricOnly = raw.biometric_only === true;
  let allowedCountries: string[] | undefined;
  if (raw.allowed_countries !== undefined) {
    if (!isStringArray(raw.allowed_countries)) return null;
    const cleanCountries = raw.allowed_countries
      .map((c) => c.trim().toUpperCase())
      .filter((c) => c === '*' || /^[A-Z]{2}$/.test(c));
    allowedCountries = cleanCountries.includes('*')
      ? ['*']
      : Array.from(new Set(cleanCountries));
  }
  let allowedPhysicalCountries: string[] | undefined;
  if (raw.allowed_physical_countries !== undefined) {
    if (!isStringArray(raw.allowed_physical_countries)) return null;
    const cleanPhysical = raw.allowed_physical_countries
      .map((c) => c.trim().toUpperCase())
      .filter((c) => c === '*' || /^[A-Z]{2}$/.test(c));
    allowedPhysicalCountries = cleanPhysical.includes('*')
      ? ['*']
      : Array.from(new Set(cleanPhysical));
  }
  let allowedIpRanges: string[] | undefined;
  if (raw.allowed_ip_ranges !== undefined) {
    if (!isStringArray(raw.allowed_ip_ranges) || raw.allowed_ip_ranges.length > 100) return null;
    const cleanIpRanges = raw.allowed_ip_ranges
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0 && entry.length <= 128);
    allowedIpRanges = cleanIpRanges.includes('*')
      ? ['*']
      : Array.from(new Set(cleanIpRanges));
  }
  const emailPolicyHash =
    typeof raw.email_policy_hash === 'string' && raw.email_policy_hash.trim().length > 0
      ? raw.email_policy_hash.trim().slice(0, 64)
      : null;
  if (raw.age_require_id !== undefined && typeof raw.age_require_id !== 'boolean') {
    return null;
  }
  const ageRequireId = raw.age_require_id === true;
  if (
    typeof raw.session_ttl_days !== 'number' ||
    !Number.isInteger(raw.session_ttl_days) ||
    raw.session_ttl_days < 0 ||
    raw.session_ttl_days > 90
  ) {
    return null;
  }
  if (
    typeof raw.block_au_vpns !== 'boolean' ||
    typeof raw.allow_verified_bots !== 'boolean' ||
    typeof raw.fail_open !== 'boolean'
  ) {
    return null;
  }
  if (
    !isStringArray(raw.allowed_bot_categories) ||
    !isStringArray(raw.bypass_paths) ||
    !isStringArray(raw.ip_allowlist)
  ) {
    return null;
  }
  if (typeof raw.auth_origin !== 'string') return null;
  let validatedAuthOrigin: string;
  try {
    validatedAuthOrigin = validateOutboundOrigin(raw.auth_origin, '23Pass policy auth_origin');
  } catch {
    return null;
  }

  if (!Array.isArray(raw.protected_routes)) return null;
  const protectedRoutes: ProtectedRouteRule[] = [];
  for (const item of raw.protected_routes) {
    const parsed = parseProtectedRouteRule(item);
    if (!parsed) return null;
    protectedRoutes.push(parsed);
  }

  if (!isRecord(raw.jwks) || !Array.isArray(raw.jwks.keys)) return null;
  const jwkKeys: Array<Record<string, unknown>> = [];
  for (const k of raw.jwks.keys) {
    if (!isRecord(k)) return null;
    jwkKeys.push(k);
  }

  let auVpnAsns: number[] = [];
  if (raw.au_vpn_asns !== undefined) {
    if (
      !Array.isArray(raw.au_vpn_asns) ||
      !raw.au_vpn_asns.every((n) => typeof n === 'number' && Number.isInteger(n))
    ) {
      return null;
    }
    auVpnAsns = raw.au_vpn_asns;
  }

  let geoToken: string | undefined;
  if (raw.geo_token !== undefined) {
    if (typeof raw.geo_token === 'string' && raw.geo_token.trim().length >= 16) {
      geoToken = raw.geo_token.trim();
    }
  }

  let revokedUsers: Record<string, number> | undefined;
  if (raw.revoked_users !== undefined) {
    if (!isRecord(raw.revoked_users)) return null;
    const cleaned: Record<string, number> = {};
    for (const [uid, ts] of Object.entries(raw.revoked_users)) {
      if (
        uid.length > 0 &&
        typeof ts === 'number' &&
        Number.isFinite(ts) &&
        Number.isInteger(ts) &&
        ts > 0
      ) {
        cleaned[uid] = ts;
      }
    }
    if (Object.keys(cleaned).length > 0) {
      revokedUsers = cleaned;
    }
  }

  if (typeof raw.updated_at !== 'string') return null;

  return {
    version,
    site_key: raw.site_key,
    hostname: raw.hostname,
    display_name: raw.display_name,
    status: raw.status,
    mode: raw.mode,
    route_strategy: raw.route_strategy,
    protected_routes: protectedRoutes,
    gate_policy: raw.gate_policy,
    min_identity_strength: raw.min_identity_strength,
    ...(requireHardwareKey ? { require_hardware_key: true } : {}),
    require_medicare: requireMedicare,
    ...(allowBiometric ? { allow_biometric: true } : {}),
    ...(biometricOnly ? { biometric_only: true } : {}),
    ...(allowedCountries ? { allowed_countries: allowedCountries } : {}),
    ...(allowedPhysicalCountries ? { allowed_physical_countries: allowedPhysicalCountries } : {}),
    ...(allowedIpRanges ? { allowed_ip_ranges: allowedIpRanges } : {}),
    ...(emailPolicyHash ? { email_policy_hash: emailPolicyHash } : {}),
    ...(minAge !== null ? { min_age: minAge } : {}),
    ...(ageRequireId ? { age_require_id: true } : {}),
    session_ttl_days: raw.session_ttl_days,
    block_au_vpns: raw.block_au_vpns,
    allow_verified_bots: raw.allow_verified_bots,
    fail_open: raw.fail_open,
    allowed_bot_categories: raw.allowed_bot_categories,
    bypass_paths: raw.bypass_paths,
    ip_allowlist: raw.ip_allowlist,
    auth_origin: validatedAuthOrigin,
    ...(isRecord(raw.entitlements) ? { entitlements: raw.entitlements } : {}),
    jwks: { keys: jwkKeys },
    au_vpn_asns: auVpnAsns,
    ...(geoToken ? { geo_token: geoToken } : {}),
    ...(revokedUsers ? { revoked_users: revokedUsers } : {}),
    updated_at: raw.updated_at,
  };
}
