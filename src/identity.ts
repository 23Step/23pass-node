export const DEFAULT_IDENTITY_API_ORIGIN = 'https://app.23pass.com.au';

export type Pass23IdentitySessionType =
  | 'document_selfie'
  | 'age_check'
  | 'bank_and_id'
  | 'australian_human';

export type Pass23IdentityDvsMode = 'off' | 'if_available' | 'required';

export type Pass23IdentitySessionStatus =
  | 'requires_input'
  | 'processing'
  | 'verified'
  | 'canceled'
  | 'expired';

export interface CreateIdentitySessionOptions {
  /** Secret API key (`sk_live_...` or `sk_test_...`) from `app.23pass.com.au/admin?tab=quickstart`. */
  secretKey: string;
  /** Verification session template (defaults to `'document_selfie'`). */
  type?: Pass23IdentitySessionType;
  /** Optional minimum strength override (`'lite'` | `'standard'` | `'strong'`). */
  requiredStrength?: 'lite' | 'standard' | 'strong';
  /** Require tapping a physical FIDO2 USB/NFC Security Key (Pro+). */
  requireHardwareKey?: boolean;
  /** Optional ID-verified minimum age (1–120). Defaults to 18 for `'age_check'`. */
  minAge?: number;
  /** Optional requested identity scopes (gated by org verification tier). */
  requiredScopes?: string[];
  /** Optional expected legal name for blind 3.1/3.2 match (`kyb_verified`+). */
  expectedFullName?: string;
  /** Optional expected birth year-month (`YYYY-MM`, `kyb_verified`+). */
  expectedBirthYm?: string;
  /** Optional expected exact DOB (`YYYY-MM-DD`, `regulated_enterprise`). */
  expectedDob?: string;
  /** Optional expected AU mobile number lock. */
  expectedMobile?: string;
  /** Optional expected AU BSB for `bank:match` (`kyb_verified`+). */
  expectedBsb?: string;
  /** Optional expected AU bank account number for `bank:match` (`kyb_verified`+). */
  expectedAccountNumber?: string;
  /** URL to redirect back to after verification completes (`?session_id=...&status=...`). */
  returnUrl?: string;
  /** Optional HTTPS webhook URL receiving HMAC-SHA256 signed `identity.session.*` events. */
  webhookUrl?: string;
  /** Your application's customer/order reference ID. */
  clientReferenceId?: string;
  /** Optional flat key-value metadata (max 10 keys). */
  metadata?: Record<string, string>;
  /** Verification & planned optional Australian Government DVS check options. */
  options?: {
    allow_returning_passkey?: boolean;
    allowed_document_types?: Array<'au_driver_licence' | 'au_passport' | 'au_photo_card'>;
    require_live_selfie?: boolean;
    dvs_check?: {
      mode?: Pass23IdentityDvsMode;
      consent_notice?: string;
    };
  };
  /** Expiry window in minutes (default 60; Free max 1440, Paid max 10080). */
  expiresInMinutes?: number;
  /** Optional API origin override (defaults to `https://app.23pass.com.au`). */
  apiOrigin?: string;
  /** Optional custom fetch implementation. */
  fetchImpl?: typeof fetch;
}

export interface Pass23IdentityVerificationReport {
  id: string;
  object: 'identity.verification_report';
  verified_user_id: string;
  verified_strength: 'lite' | 'standard' | 'strong';
  verified_lane: string;
  verified_factors: string[];
  verified_hardware_key: boolean;
  reused_passkey_network: boolean;
  verified_scopes: string[];
  document_check: {
    status: 'verified' | 'not_required';
    doc_type: string | null;
    doc_issuer_state: string | null;
    ephemeral_zero_storage: true;
  };
  selfie_check: {
    status: 'verified' | 'not_required';
    liveness_verified: boolean;
    face_matched: boolean;
  };
  bank_check: {
    status: 'verified' | 'not_required';
    apra_adi_verified: boolean;
    bank_institution: string | null;
    bank_name_matched: boolean;
  };
  dvs_check: {
    requested: boolean;
    mode: Pass23IdentityDvsMode;
    status: 'not_requested' | 'planned_not_enabled' | 'verified' | 'failed';
    provider: 'au_dvs_gsp' | null;
    note: string;
  };
  identity_match: Record<string, unknown> | null;
  disclosed_claims?: Record<string, unknown> | null;
  country: string;
  is_au_vpn: boolean;
  receipt_hash: string;
  verified_at: string;
}

export interface Pass23IdentitySession {
  id: string;
  object: 'identity.verification_session';
  org_id: string;
  type: Pass23IdentitySessionType;
  status: Pass23IdentitySessionStatus;
  client_secret: string;
  url: string;
  required_strength: 'lite' | 'standard' | 'strong';
  require_hardware_key: boolean;
  min_age: number | null;
  required_scopes: string[];
  return_url: string | null;
  webhook_url: string | null;
  client_reference_id: string | null;
  metadata: Record<string, string>;
  options: {
    allow_returning_passkey: boolean;
    allowed_document_types: string[];
    require_live_selfie: boolean;
    dvs_check: {
      mode: Pass23IdentityDvsMode;
      status: string;
      consent_notice?: string;
    };
  };
  last_error: { code: string; reason: string } | null;
  last_verification_report: Pass23IdentityVerificationReport | null;
  redacted_at: string | null;
  expires_at: string;
  created_at: string;
  updated_at: string;
}

export interface IdentityApiCallOptions {
  secretKey: string;
  apiOrigin?: string;
  fetchImpl?: typeof fetch;
}

function resolveApiBase(apiOrigin?: string): string {
  return (apiOrigin || DEFAULT_IDENTITY_API_ORIGIN).trim().replace(/\/+$/, '');
}

async function identityApiRequest<T>(
  path: string,
  init: RequestInit,
  options: IdentityApiCallOptions,
): Promise<T> {
  const secretKey = options.secretKey.trim();
  if (!secretKey) {
    throw new Error('23Pass Identity requires a non-empty secretKey');
  }
  const fetchFn = options.fetchImpl ?? fetch;
  const res = await fetchFn(`${resolveApiBase(options.apiOrigin)}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${secretKey}`,
      'Content-Type': 'application/json',
      ...(init.headers ?? {}),
    },
  });
  const payload = (await res.json().catch(() => null)) as
    | (T & { error?: string; code?: string })
    | null;
  if (!res.ok) {
    const err = new Error(payload?.error || `23Pass Identity API error (HTTP ${res.status})`) as Error & {
      status?: number;
      code?: string;
    };
    err.status = res.status;
    err.code = payload?.code;
    throw err;
  }
  return payload as T;
}

/**
 * Creates a new 23Pass Identity Verification Session (`POST /api/v1/identity/sessions`).
 * Unlimited zero-metered sessions on paid plans (A$0 per check).
 */
export async function createIdentitySession(
  options: CreateIdentitySessionOptions,
): Promise<Pass23IdentitySession> {
  const body: Record<string, unknown> = {
    type: options.type ?? 'document_selfie',
  };
  if (options.requiredStrength) body.required_strength = options.requiredStrength;
  if (options.requireHardwareKey !== undefined) body.require_hardware_key = options.requireHardwareKey;
  if (options.minAge !== undefined) body.min_age = options.minAge;
  if (options.requiredScopes) body.required_scopes = options.requiredScopes;
  if (options.expectedFullName) body.expected_full_name = options.expectedFullName;
  if (options.expectedBirthYm) body.expected_birth_ym = options.expectedBirthYm;
  if (options.expectedDob) body.expected_dob = options.expectedDob;
  if (options.expectedMobile) body.expected_mobile = options.expectedMobile;
  if (options.expectedBsb) body.expected_bsb = options.expectedBsb;
  if (options.expectedAccountNumber) body.expected_account_number = options.expectedAccountNumber;
  if (options.returnUrl) body.return_url = options.returnUrl;
  if (options.webhookUrl) body.webhook_url = options.webhookUrl;
  if (options.clientReferenceId) body.client_reference_id = options.clientReferenceId;
  if (options.metadata) body.metadata = options.metadata;
  if (options.options) body.options = options.options;
  if (options.expiresInMinutes !== undefined) body.expires_in_minutes = options.expiresInMinutes;

  return identityApiRequest<Pass23IdentitySession>(
    '/api/v1/identity/sessions',
    { method: 'POST', body: JSON.stringify(body) },
    options,
  );
}

/**
 * Retrieves an existing 23Pass Identity Verification Session and its structured Verification Report.
 */
export async function getIdentitySession(
  options: IdentityApiCallOptions & { sessionId: string },
): Promise<Pass23IdentitySession> {
  return identityApiRequest<Pass23IdentitySession>(
    `/api/v1/identity/sessions/${encodeURIComponent(options.sessionId.trim())}`,
    { method: 'GET' },
    options,
  );
}

/**
 * Lists recent 23Pass Identity Verification Sessions for your organisation.
 */
export async function listIdentitySessions(
  options: IdentityApiCallOptions & {
    status?: Pass23IdentitySessionStatus;
    clientReferenceId?: string;
    limit?: number;
  },
): Promise<{ sessions: Pass23IdentitySession[]; quota: Record<string, unknown> }> {
  const qs = new URLSearchParams();
  if (options.status) qs.set('status', options.status);
  if (options.clientReferenceId) qs.set('client_reference_id', options.clientReferenceId);
  if (options.limit) qs.set('limit', String(options.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return identityApiRequest<{ sessions: Pass23IdentitySession[]; quota: Record<string, unknown> }>(
    `/api/v1/identity/sessions${suffix}`,
    { method: 'GET' },
    options,
  );
}

/**
 * Cancels an active `requires_input` Identity Verification Session.
 */
export async function cancelIdentitySession(
  options: IdentityApiCallOptions & { sessionId: string },
): Promise<Pass23IdentitySession> {
  return identityApiRequest<Pass23IdentitySession>(
    `/api/v1/identity/sessions/${encodeURIComponent(options.sessionId.trim())}/cancel`,
    { method: 'POST', body: '{}' },
    options,
  );
}

/**
 * Immediately redacts short-lived disclosed claims and masked hints on an Identity Verification Session.
 */
export async function redactIdentitySession(
  options: IdentityApiCallOptions & { sessionId: string },
): Promise<Pass23IdentitySession> {
  return identityApiRequest<Pass23IdentitySession>(
    `/api/v1/identity/sessions/${encodeURIComponent(options.sessionId.trim())}/redact`,
    { method: 'POST', body: '{}' },
    options,
  );
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Verifies the HMAC-SHA256 `X-23Pass-Signature` webhook header (`t=<unix>,v1=<hex>`)
 * using Web Crypto (works across Node.js 20+, Cloudflare Workers, Deno, Bun, and Edge runtimes).
 */
export async function verify23PassWebhookSignature(input: {
  rawBody: string;
  signatureHeader: string | null | undefined;
  webhookSecret: string;
  toleranceSeconds?: number;
  nowUnixSeconds?: number;
}): Promise<{ valid: boolean; reason?: string; timestamp?: number }> {
  if (!input.signatureHeader) {
    return { valid: false, reason: 'missing_signature_header' };
  }
  if (!input.webhookSecret) {
    return { valid: false, reason: 'missing_webhook_secret' };
  }

  let timestamp: number | null = null;
  const signatures: string[] = [];
  for (const part of input.signatureHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === 't') {
      const parsed = Number(v);
      if (Number.isFinite(parsed) && parsed > 0) timestamp = parsed;
    } else if (k === 'v1' && v) {
      signatures.push(v.toLowerCase());
    }
  }

  if (!timestamp || signatures.length === 0) {
    return { valid: false, reason: 'malformed_signature_header' };
  }

  const now = input.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = input.toleranceSeconds ?? 300;
  if (Math.abs(now - timestamp) > tolerance) {
    return { valid: false, reason: 'timestamp_out_of_tolerance', timestamp };
  }

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(input.webhookSecret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = await crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(`${timestamp}.${input.rawBody}`),
  );
  const expectedHex = Array.from(new Uint8Array(mac))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  const matched = signatures.some((sig) => timingSafeEqualHex(sig, expectedHex));
  return matched
    ? { valid: true, timestamp }
    : { valid: false, reason: 'signature_mismatch', timestamp };
}
