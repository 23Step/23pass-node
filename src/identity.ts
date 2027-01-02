import { validateOutboundOrigin, type KycStrength } from './types.js';

export const DEFAULT_IDENTITY_API_ORIGIN = 'https://app.23pass.com.au';

export type Pass23IdentityDocumentType =
  | 'au_driver_licence'
  | 'au_passport'
  | 'au_photo_card'
  | 'au_immicard'
  | 'global_passport'
  | 'global_national_id'
  | 'us_ca_driver_licence'
  | 'uk_driver_licence'
  | 'nz_driver_licence';

export interface Pass23IdentityDvsConsent {
  version: string;
  recipient_name: string;
  purpose?: string;
  privacy_policy_url?: string;
  alternative_verification_url?: string;
  alternative_verification_note?: string;
}

export interface Pass23IdentitySessionOptions {
  allow_returning_passkey?: boolean;
  allowed_document_types?: Pass23IdentityDocumentType[];
  require_live_selfie?: boolean;
  require_medicare?: boolean;
  max_id_age_days?: number;
  allow_biometric?: boolean;
  biometric_only?: boolean;
  allowed_countries?: string[];
  allowed_physical_countries?: string[];
  allowed_ip_ranges?: string[];
  ip_allowlist?: string[];
  email_filter?: Record<string, unknown>;
}

export type Pass23IdentitySessionType =
  | 'document_selfie'
  | 'age_check'
  | 'bank_and_id'
  | 'australian_human';

export type Pass23IdentitySessionStatus =
  | 'requires_input'
  | 'processing'
  | 'verified'
  | 'canceled'
  | 'expired';

export interface CreateIdentitySessionOptions {
  /** Secret API key (`sk_live_...` or `sk_test_...`) from `app.23pass.com.au/admin/quickstart`. */
  secretKey: string;
  /** Verification session template (defaults to `'document_selfie'`). */
  type?: Pass23IdentitySessionType;
  /** Optional minimum strength override (`'lite'` | `'standard'` | `'strong'`). */
  requiredStrength?: KycStrength;
  /** Require tapping a physical FIDO2 USB/NFC Security Key (Pro+). */
  requireHardwareKey?: boolean;
  /** Require supplementary AU Medicare Card (available when Standard, Strong, or Biometric is ON). */
  requireMedicare?: boolean;
  /** Maximum acceptable age in days of an existing verified Photo ID before requiring fresh capture (1–3650). */
  maxIdAgeDays?: number;
  /** Explicit IVS Act 2023 DVS disclosure consent metadata (required when requesting DVS scopes). */
  dvsConsent?: Pass23IdentityDvsConsent;
  /** Configurable TTL in minutes for burn-on-read encrypted `disclosed_claims` (1–15; default 15). */
  disclosedClaimsTtlMinutes?: number;
  /** Allow Biometric (Photo ID + 3D Selfie) mode without AU SMS/Bank. */
  allowBiometric?: boolean;
  /** Restrict verification to Biometric mode only. */
  biometricOnly?: boolean;
  /** Allowed ISO-3166-1 alpha-2 ID issuing countries (e.g. `['AU']` or `['*']`). */
  allowedCountries?: string[];
  /** Allowed ISO-3166-1 alpha-2 physical/IP location countries (e.g. `['*']` Any Country default, `['AU']`, or custom ISO-2 list). */
  allowedPhysicalCountries?: string[];
  /** Restrictive IP / CIDR range filter (e.g. `['*']` Any IP default, or explicit IPv4/IPv6 CIDR list). */
  allowedIpRanges?: string[];
  /** Trusted network IP/CIDR allowlist (exempts physical country / VPN friction while still requiring full identity verification). */
  ipAllowlist?: string[];
  /** Orthogonal email filter policy. */
  emailFilter?: Record<string, unknown>;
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
  /** Optional expected email address for `email:match` (verified via 23Pass OTP). */
  expectedEmail?: string;
  /** Optional expected 10-digit AU Medicare card number for RAM-only `medicare:match` (`au_healthcare_medicare` capability; requires `expectedFullName`). */
  expectedMedicareNumber?: string;
  /** Optional expected AU Medicare IRN (`1`–`9`) paired with `expectedMedicareNumber`. */
  expectedMedicareIrn?: string;
  /** When true (default), `medicare:match` also matches reissued Medicare cards whose first 9 digits + IRN match. */
  expectedMedicareAllowReissued?: boolean;
  /** Optional org-scoped pairwise subject (`p23id_...`) from a prior verified session to lock repeat checks to the exact same verified Australian human. */
  expectedPairwiseSub?: string;
  /** Optional Connected Customer Org ID (`corg_...` or `external_org_id`) for platform KYB enforcement & consent branding. */
  onBehalfOf?: string;
  /** Optional explicit KYB tier cap (`'standard' | 'kyb_verified' | 'regulated_enterprise'`). */
  maxVerificationTier?: Pass23OrgVerificationTier;
  /** URL to redirect back to after verification completes (`?session_id=...&status=...`). */
  returnUrl?: string;
  /** Optional HTTPS webhook URL receiving HMAC-SHA256 signed `identity.session.*` events. */
  webhookUrl?: string;
  /** Your application's customer/order reference ID. */
  clientReferenceId?: string;
  /** Optional flat key-value metadata (max 10 keys). */
  metadata?: Record<string, string>;
  /** Verification session options. */
  options?: Pass23IdentitySessionOptions;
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
  verified_strength: KycStrength;
  verified_lane: string;
  verified_factors: string[];
  verified_hardware_key: boolean;
  reused_passkey_network: boolean;
  verified_scopes: string[];
  document_check: {
    status: 'verified' | 'not_required';
    doc_type: string | null;
    doc_issuer_state: string | null;
    issuing_country?: string | null;
    nationality?: string | null;
    document_expiry_ym?: string | null;
    document_verified_at?: string | null;
    ephemeral_zero_storage: true;
  };
  selfie_check: {
    status: 'verified' | 'not_required';
    liveness_verified: boolean;
    face_matched: boolean;
    liveness_method?: string | null;
    biometric_verified_at?: string | null;
  };
  bank_check: {
    status: 'verified' | 'not_required';
    apra_adi_verified: boolean;
    bank_institution: string | null;
    bank_name_matched: boolean;
    cop_status?: string | null;
  };
  medicare_check?: {
    status: 'verified' | 'not_required';
    valid_to: string | null;
    verified_at: string | null;
  };
  email_check?: {
    status: 'verified' | 'not_required';
    email_matched: boolean;
    email_domain: string | null;
  };
  identity_match: Record<string, unknown> | null;
  disclosed_claims?: Record<string, unknown> | null;
  disclosed_claims_consumed_at?: string | null;
  disclosed_claims_burned?: boolean;
  consent_attestation?: {
    consented_at: string;
    consent_version: string;
    consent_text_hash: string;
    dvs_consent_included: boolean;
    alternative_offered?: boolean;
    alternative_verification_url?: string | null;
    purpose?: string | null;
    delegated_agent_name?: string | null;
    on_behalf_of_name?: string | null;
    on_behalf_of_abn_acn?: string | null;
    privacy_policy_url?: string | null;
    scopes: string[];
  } | null;
  signed_evidence_jwt?: string | null;
  /** Physical / network IP geolocation country observed at verification completion (present ONLY when `location:country` scope is requested). */
  country?: string;
  /** Verified government ID / document country of the caller (present ONLY when `identity:country`, `country:<ISO2>`, `identity:document_metadata`, or DVS document scope is requested). */
  identity_country?: string;
  /** Australian VPN exit signal (present ONLY when `location:country` scope is requested). */
  is_au_vpn?: boolean;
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
  required_strength: KycStrength;
  require_hardware_key: boolean;
  require_medicare?: boolean;
  max_id_age_days?: number | null;
  dvs_consent_required?: boolean;
  delegated_dvs_agent_name?: string | null;
  min_age: number | null;
  required_scopes: string[];
  on_behalf_of?: {
    customer_org_id: string;
    external_org_id: string | null;
    name: string;
    abn_acn: string | null;
    austrac_enrolment_id?: string | null;
    privacy_policy_url?: string | null;
    verification_tier: Pass23OrgVerificationTier;
  } | null;
  expected_email_masked?: string | null;
  expected_email_domain?: string | null;
  has_expected_subject_lock?: boolean;
  expected_pairwise_sub?: string | null;
  return_url: string | null;
  webhook_url: string | null;
  client_reference_id: string | null;
  metadata: Record<string, string>;
  options: {
    allow_returning_passkey: boolean;
    allowed_document_types: string[];
    require_live_selfie: boolean;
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
  return validateOutboundOrigin(apiOrigin || DEFAULT_IDENTITY_API_ORIGIN, '23Pass Identity apiOrigin');
}

const defaultFetch: typeof fetch = (input, init) => globalThis.fetch(input, init);

async function identityApiRequest<T>(
  path: string,
  init: RequestInit,
  options: IdentityApiCallOptions,
): Promise<T> {
  const secretKey = options.secretKey.trim();
  if (!secretKey) {
    throw new Error('23Pass Identity requires a non-empty secretKey');
  }
  const fetchFn = options.fetchImpl ?? defaultFetch;
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), 10_000) : null;
  let res: Response;
  try {
    res = await fetchFn(`${resolveApiBase(options.apiOrigin)}${path}`, {
      ...init,
      redirect: 'manual',
      ...(controller ? { signal: controller.signal } : {}),
      headers: {
        Authorization: `Bearer ${secretKey}`,
        'Content-Type': 'application/json',
        ...(init.headers ?? {}),
      },
    });
  } finally {
    if (timer) clearTimeout(timer);
  }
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
  if (options.requireMedicare !== undefined) body.require_medicare = options.requireMedicare;
  if (options.maxIdAgeDays !== undefined) body.max_id_age_days = options.maxIdAgeDays;
  if (options.dvsConsent) body.dvs_consent = options.dvsConsent;
  if (options.disclosedClaimsTtlMinutes !== undefined) {
    body.disclosed_claims_ttl_minutes = options.disclosedClaimsTtlMinutes;
  }
  if (options.allowBiometric !== undefined) body.allow_biometric = options.allowBiometric;
  if (options.biometricOnly !== undefined) body.biometric_only = options.biometricOnly;
  if (options.allowedCountries) body.allowed_countries = options.allowedCountries;
  if (options.allowedPhysicalCountries) {
    body.allowed_physical_countries = options.allowedPhysicalCountries;
  }
  if (options.allowedIpRanges) {
    body.allowed_ip_ranges = options.allowedIpRanges;
  }
  if (options.ipAllowlist) {
    body.ip_allowlist = options.ipAllowlist;
  }
  if (options.emailFilter) body.email_filter = options.emailFilter;
  if (options.minAge !== undefined) body.min_age = options.minAge;
  if (options.requiredScopes) body.required_scopes = options.requiredScopes;
  if (options.expectedFullName) body.expected_full_name = options.expectedFullName;
  if (options.expectedBirthYm) body.expected_birth_ym = options.expectedBirthYm;
  if (options.expectedDob) body.expected_dob = options.expectedDob;
  if (options.expectedMobile) body.expected_mobile = options.expectedMobile;
  if (options.expectedBsb) body.expected_bsb = options.expectedBsb;
  if (options.expectedAccountNumber) body.expected_account_number = options.expectedAccountNumber;
  if (options.expectedEmail) body.expected_email = options.expectedEmail;
  if (options.expectedMedicareNumber) body.expected_medicare_number = options.expectedMedicareNumber;
  if (options.expectedMedicareIrn) body.expected_medicare_irn = options.expectedMedicareIrn;
  if (options.expectedMedicareAllowReissued !== undefined) {
    body.expected_medicare_allow_reissued = options.expectedMedicareAllowReissued;
  }
  if (options.expectedPairwiseSub) body.expected_pairwise_sub = options.expectedPairwiseSub;
  if (options.onBehalfOf) body.on_behalf_of = options.onBehalfOf;
  if (options.maxVerificationTier) body.max_verification_tier = options.maxVerificationTier;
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

export interface GetIdentitySessionOptions extends IdentityApiCallOptions {
  sessionId: string;
}

export interface ListIdentitySessionsOptions extends IdentityApiCallOptions {
  status?: Pass23IdentitySessionStatus;
  clientReferenceId?: string;
  limit?: number;
}

export interface ListIdentitySessionsResponse {
  sessions: Pass23IdentitySession[];
  quota: Record<string, unknown>;
}

export interface CancelIdentitySessionOptions extends IdentityApiCallOptions {
  sessionId: string;
}

export interface RedactIdentitySessionOptions extends IdentityApiCallOptions {
  sessionId: string;
}

/**
 * Retrieves an existing 23Pass Identity Verification Session and its structured Verification Report.
 */
export async function getIdentitySession(
  options: GetIdentitySessionOptions,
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
  options: ListIdentitySessionsOptions,
): Promise<ListIdentitySessionsResponse> {
  const qs = new URLSearchParams();
  if (options.status) qs.set('status', options.status);
  if (options.clientReferenceId) qs.set('client_reference_id', options.clientReferenceId);
  if (options.limit) qs.set('limit', String(options.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return identityApiRequest<ListIdentitySessionsResponse>(
    `/api/v1/identity/sessions${suffix}`,
    { method: 'GET' },
    options,
  );
}

/**
 * Cancels an active `requires_input` Identity Verification Session.
 */
export async function cancelIdentitySession(
  options: CancelIdentitySessionOptions,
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
  options: RedactIdentitySessionOptions,
): Promise<Pass23IdentitySession> {
  return identityApiRequest<Pass23IdentitySession>(
    `/api/v1/identity/sessions/${encodeURIComponent(options.sessionId.trim())}/redact`,
    { method: 'POST', body: '{}' },
    options,
  );
}

// ==================== CONNECTED CUSTOMER ORGS & ENTERPRISE SSO/SCIM PLATFORM API ====================

export type Pass23OrgVerificationTier = 'standard' | 'kyb_verified' | 'regulated_enterprise';
export type Pass23SsoAssurancePolicy = 'idp_only' | 'idp_plus_23pass';

export interface Pass23PlatformCustomerOrg {
  id: string;
  object: 'platform.customer_organization';
  platform_org_id: string;
  external_org_id: string | null;
  name: string;
  slug: string;
  abn_acn: string | null;
  austrac_enrolment_id?: string | null;
  privacy_policy_url?: string | null;
  verified_domains: string[];
  verification_tier: Pass23OrgVerificationTier;
  kyb_notes: string | null;
  kyb_verified_at: string | null;
  sso: {
    enabled: boolean;
    enforce_sso: boolean;
    assurance_policy: Pass23SsoAssurancePolicy;
    min_strength: KycStrength;
    require_hardware_key: boolean;
    provider: string | null;
    protocol: 'oidc' | 'saml' | null;
    display_name: string | null;
    issuer_url: string | null;
    client_id: string | null;
    has_client_secret: boolean;
    saml_idp_entity_id: string | null;
    saml_idp_sso_url: string | null;
    saml_certificate_count: number;
    default_role: string;
    group_role_map: Record<string, string[]>;
    sp_endpoints: {
      oidc_redirect_uri: string;
      saml_entity_id: string;
      saml_acs_url: string;
      saml_metadata_url: string;
      scim_base_url: string;
    };
  };
  scim: {
    enabled: boolean;
    token_prefix: string | null;
    base_url: string;
  };
  webhook_url: string | null;
  status: 'active' | 'suspended';
  created_at: string;
  updated_at: string;
}

export interface CreatePlatformCustomerOrgOptions extends IdentityApiCallOptions {
  externalOrgId?: string;
  name: string;
  slug?: string;
  abnAcn?: string | null;
  austracEnrolmentId?: string | null;
  privacyPolicyUrl?: string | null;
  verifiedDomains?: string[];
  ssoEnforce?: boolean;
  ssoAssurancePolicy?: Pass23SsoAssurancePolicy;
  ssoMinStrength?: KycStrength;
  ssoRequireHardwareKey?: boolean;
  webhookUrl?: string | null;
}

export interface CreatePlatformCustomerOrgResponse {
  organization: Pass23PlatformCustomerOrg;
  created: boolean;
}

export interface GetPlatformCustomerOrgOptions extends IdentityApiCallOptions {
  customerOrgId: string;
}

export interface PlatformCustomerOrgResponse {
  organization: Pass23PlatformCustomerOrg;
}

export interface ListPlatformCustomerOrgsOptions extends IdentityApiCallOptions {
  search?: string;
  externalOrgId?: string;
  limit?: number;
}

export interface ListPlatformCustomerOrgsResponse {
  organizations: Pass23PlatformCustomerOrg[];
  total: number;
}

export interface UpdatePlatformCustomerOrgOptions extends IdentityApiCallOptions {
  customerOrgId: string;
  patch: Record<string, unknown>;
}

export interface CreateCustomerOrgSsoSetupLinkOptions extends IdentityApiCallOptions {
  customerOrgId: string;
  returnUrl?: string;
  expiresInMinutes?: number;
}

export interface CustomerOrgSsoSetupLinkResponse {
  customer_org_id: string;
  url: string;
  token: string;
  expires_at: string;
}

export interface RotateCustomerOrgScimTokenOptions extends IdentityApiCallOptions {
  customerOrgId: string;
}

export interface RotateCustomerOrgScimTokenResponse {
  customer_org_id: string;
  scim_base_url: string;
  token: string;
  token_prefix: string;
}

export interface UpdatePlatformWebhookUrlOptions extends IdentityApiCallOptions {
  webhookUrl: string | null;
}

export interface UpdatePlatformWebhookUrlResponse {
  platform_org_id: string;
  webhook_url: string | null;
}

export interface Verify23PassWebhookSignatureInput {
  rawBody: string;
  signatureHeader: string | null | undefined;
  webhookSecret: string;
  toleranceSeconds?: number;
  nowUnixSeconds?: number;
}

export interface Verify23PassWebhookSignatureResult {
  valid: boolean;
  reason?:
    | 'missing_signature_header'
    | 'missing_webhook_secret'
    | 'malformed_signature_header'
    | 'timestamp_out_of_tolerance'
    | 'signature_mismatch';
  timestamp?: number;
}

export async function createPlatformCustomerOrg(
  options: CreatePlatformCustomerOrgOptions,
): Promise<CreatePlatformCustomerOrgResponse> {
  const body: Record<string, unknown> = { name: options.name };
  if (options.externalOrgId) body.external_org_id = options.externalOrgId;
  if (options.slug) body.slug = options.slug;
  if (options.abnAcn !== undefined) body.abn_acn = options.abnAcn;
  if (options.austracEnrolmentId !== undefined) {
    body.austrac_enrolment_id = options.austracEnrolmentId;
  }
  if (options.privacyPolicyUrl !== undefined) {
    body.privacy_policy_url = options.privacyPolicyUrl;
  }
  if (options.verifiedDomains) body.verified_domains = options.verifiedDomains;
  if (options.ssoEnforce !== undefined) body.sso_enforce = options.ssoEnforce;
  if (options.ssoAssurancePolicy) body.sso_assurance_policy = options.ssoAssurancePolicy;
  if (options.ssoMinStrength) body.sso_min_strength = options.ssoMinStrength;
  if (options.ssoRequireHardwareKey !== undefined) {
    body.sso_require_hardware_key = options.ssoRequireHardwareKey;
  }
  if (options.webhookUrl !== undefined) body.webhook_url = options.webhookUrl;
  return identityApiRequest<CreatePlatformCustomerOrgResponse>(
    '/api/v1/platform/organizations',
    { method: 'POST', body: JSON.stringify(body) },
    options,
  );
}

export async function getPlatformCustomerOrg(
  options: GetPlatformCustomerOrgOptions,
): Promise<PlatformCustomerOrgResponse> {
  return identityApiRequest<PlatformCustomerOrgResponse>(
    `/api/v1/platform/organizations/${encodeURIComponent(options.customerOrgId.trim())}`,
    { method: 'GET' },
    options,
  );
}

export async function listPlatformCustomerOrgs(
  options: ListPlatformCustomerOrgsOptions,
): Promise<ListPlatformCustomerOrgsResponse> {
  const qs = new URLSearchParams();
  if (options.search) qs.set('search', options.search);
  if (options.externalOrgId) qs.set('external_org_id', options.externalOrgId);
  if (options.limit) qs.set('limit', String(options.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return identityApiRequest<ListPlatformCustomerOrgsResponse>(
    `/api/v1/platform/organizations${suffix}`,
    { method: 'GET' },
    options,
  );
}

export async function updatePlatformCustomerOrg(
  options: UpdatePlatformCustomerOrgOptions,
): Promise<PlatformCustomerOrgResponse> {
  return identityApiRequest<PlatformCustomerOrgResponse>(
    `/api/v1/platform/organizations/${encodeURIComponent(options.customerOrgId.trim())}`,
    { method: 'PATCH', body: JSON.stringify(options.patch) },
    options,
  );
}

export async function createCustomerOrgSsoSetupLink(
  options: CreateCustomerOrgSsoSetupLinkOptions,
): Promise<CustomerOrgSsoSetupLinkResponse> {
  const body: Record<string, unknown> = {};
  if (options.returnUrl) body.return_url = options.returnUrl;
  if (options.expiresInMinutes !== undefined) body.expires_in_minutes = options.expiresInMinutes;
  return identityApiRequest<CustomerOrgSsoSetupLinkResponse>(
    `/api/v1/platform/organizations/${encodeURIComponent(options.customerOrgId.trim())}/sso/setup-link`,
    { method: 'POST', body: JSON.stringify(body) },
    options,
  );
}

export async function rotateCustomerOrgScimToken(
  options: RotateCustomerOrgScimTokenOptions,
): Promise<RotateCustomerOrgScimTokenResponse> {
  return identityApiRequest<RotateCustomerOrgScimTokenResponse>(
    `/api/v1/platform/organizations/${encodeURIComponent(options.customerOrgId.trim())}/scim/token`,
    { method: 'POST', body: '{}' },
    options,
  );
}

export async function updatePlatformWebhookUrl(
  options: UpdatePlatformWebhookUrlOptions,
): Promise<UpdatePlatformWebhookUrlResponse> {
  return identityApiRequest<UpdatePlatformWebhookUrlResponse>(
    '/api/v1/platform/webhook',
    { method: 'PATCH', body: JSON.stringify({ webhook_url: options.webhookUrl }) },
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
export async function verify23PassWebhookSignature(
  input: Verify23PassWebhookSignatureInput,
): Promise<Verify23PassWebhookSignatureResult> {
  if (!input.signatureHeader || !input.signatureHeader.trim()) {
    return { valid: false, reason: 'missing_signature_header' };
  }
  // LOW-08 (Internal Pentest #11): Trim webhookSecret consistently with signPass23WebhookPayload
  // and reject empty/whitespace-only secrets.
  const cleanSecret = typeof input.webhookSecret === 'string' ? input.webhookSecret.trim() : '';
  if (!cleanSecret) {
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
      if (timestamp !== null || !/^\d{1,12}$/.test(v)) {
        return { valid: false, reason: 'malformed_signature_header' };
      }
      const parsed = Number.parseInt(v, 10);
      if (!Number.isSafeInteger(parsed) || parsed <= 0) {
        return { valid: false, reason: 'malformed_signature_header' };
      }
      timestamp = parsed;
    } else if (k === 'v1' && /^[0-9a-f]{64}$/i.test(v)) {
      if (signatures.length < 8) {
        signatures.push(v.toLowerCase());
      }
    }
  }

  if (!timestamp || signatures.length === 0) {
    return { valid: false, reason: 'malformed_signature_header' };
  }

  const now = input.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = input.toleranceSeconds ?? 300;
  // LOW-07 (Internal Pentest #6): Reject non-finite (NaN/Infinity) or negative tolerances fail-closed.
  if (!Number.isFinite(tolerance) || tolerance < 0 || Math.abs(now - timestamp) > tolerance) {
    return { valid: false, reason: 'timestamp_out_of_tolerance', timestamp };
  }

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(cleanSecret),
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
