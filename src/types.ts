export type GatePolicy = 'foreign_only' | 'all_traffic';
export type RouteStrategy = 'protect_listed' | 'protect_all';
export type HttpMethod = 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS';
export type UnauthAction = 'auto' | 'redirect' | 'json_401' | 'block_403';
export type KycStrength = 'lite' | 'standard' | 'strong';
export type TenantMode = 'enforce' | 'monitor';
export type TenantStatus = 'active' | 'disabled';

export type IdentityLane =
  | 'default_id_sms'
  | 'default_id_bank'
  | 'lite_sms'
  | 'lite_bank'
  | 'strong_id_sms_bank';

export type SdkVerificationLane = IdentityLane | 'domestic_fastpath' | 'monitor_pass';

export interface ProtectedRouteRule {
  pattern: string;
  methods?: HttpMethod[];
  gate_policy?: GatePolicy;
  min_identity_strength?: KycStrength;
  unauth_action?: UnauthAction;
}

export interface Pass23EdgeJwtClaims {
  iss: string;
  sub: string;
  aud: string;
  exp: number;
  iat: number;
  jti: string;
  kyc_verified: true;
  kyc_lane: SdkVerificationLane;
  kyc_strength?: KycStrength;
  country: string;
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
  kyc_lane?: SdkVerificationLane;
  kyc_strength?: KycStrength;
  token_use?: 'session' | 'callback' | 'sdk_action';
  jti?: string;
  issued_at?: string;
  expires_at?: string;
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
    unauth_action: unauthAction,
  };
}

/**
 * Lightweight, dependency-free runtime validator for `GET /api/v1/policy` snapshots.
 */
export function parseSdkPolicySnapshot(raw: unknown): SdkPolicySnapshot | null {
  if (!isRecord(raw)) return null;

  const version = raw.version === undefined ? 1 : raw.version;
  if (typeof version !== 'number' || !Number.isInteger(version) || version < 1) return null;

  if (typeof raw.site_key !== 'string' || raw.site_key.length === 0) return null;
  if (typeof raw.hostname !== 'string' || raw.hostname.length === 0) return null;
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
  try {
    new URL(raw.auth_origin);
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
    session_ttl_days: raw.session_ttl_days,
    block_au_vpns: raw.block_au_vpns,
    allow_verified_bots: raw.allow_verified_bots,
    fail_open: raw.fail_open,
    allowed_bot_categories: raw.allowed_bot_categories,
    bypass_paths: raw.bypass_paths,
    ip_allowlist: raw.ip_allowlist,
    auth_origin: raw.auth_origin,
    ...(isRecord(raw.entitlements) ? { entitlements: raw.entitlements } : {}),
    jwks: { keys: jwkKeys },
    au_vpn_asns: auVpnAsns,
    ...(geoToken ? { geo_token: geoToken } : {}),
    updated_at: raw.updated_at,
  };
}
