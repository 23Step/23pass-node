# Changelog

## 2.7.0 — 2026-12-29

- **Separate Physical IP & Document Country Filters:** Added `allowed_physical_countries` (`allowedPhysicalCountries`) across Site Guard policy/route rules and 23Pass Identity sessions, cleanly separated from `allowed_countries` (accepted government ID issuing countries), with fail-closed deny-all handling for explicit empty/disjoint rule intersections.
- **23AML / DVS / Medicare & ImmiCard Readiness:** Added `au_immicard` and `global_passport` Identity document types, `requireMedicare` / `medicare_check`, `maxIdAgeDays`, IVS Act 2023 `dvsConsent` & `consent_attestation`, `disclosedClaimsTtlMinutes`, `signed_evidence_jwt`, `delegated_dvs_agent_name`, and `austrac_enrolment_id` support.
- **Strictly Scope-Gated Identity Reports:** Updated `Pass23IdentityVerificationReport` so `country` and `is_au_vpn` are returned only when `location:country` is requested, and `identity_country` is returned only when an identity/document country scope is requested.
- **Biometric Standardization:** Standardized legacy `default_id_hardened` / `allow_id_only_hardened` onto `default_id_biometric` / `allow_biometric`.
- **Security hardening (Internal Pentest #1 & #2):**
  - Preserved `rawPathname` across Hono middleware and `evaluateRequest()` against encoded dot-segment route bypasses.
  - Preserved Cloudflare Tor sentinel `'T1'` in geo resolution and `session_country` cookie sealing so Tor-to-clearnet replays trigger geo-jump revocation.
  - Enforced `X-Forwarded-Host` origin pinning against the site's registered policy hostname even when `trustForwardedHost` is enabled.
  - Capped parsed `X-23Pass-Signature` `v1` webhook signatures (supporting zero-downtime dual-signed webhook secret rotation without DoS risk), propagated `email_verified` / `email_policy_hash` callback claims, guarded missing `user_id` callback responses, and failed closed on missing callback state cookies before remote `/api/v1/verify` redemption.
  - Upgraded `@noble/post-quantum` to `^0.8.1`.

## 2.6.0 — 2026-12-26

- Added dual ESM + CommonJS builds (`exports` with `import` and `require` conditions) and `sideEffects: false` for seamless Node16/NodeNext/Bundler/CommonJS consumption.
- Added **Connected Customer Orgs & Enterprise SSO/SCIM Platform API** helpers (`createCustomerOrganization`, `getCustomerOrganization`, `listCustomerOrganizations`, `updateCustomerOrganization`, `createCustomerSsoSetupLink`, `rotateCustomerScimToken`, `configurePlatformWebhook`) plus `on_behalf_of` and `email:match` Identity support.
- Added **Global Biometric Passport Verification**, **Country Filters**, **Email Filters**, opt-in **Hardened ID + Face Only** (`allow_id_only_hardened`), `action_guard_enabled` policy sync, and **Identity** `allow_returning_passkey` / `expected_pairwise_sub` subject lock options.
- Restored privacy-preserving batched route/action metrics reporting (`POST /api/v1/sdk/metrics` & `guard.flushMetrics()`) and defaulted fail-open during Monitor Mode onboarding until Enforce.
- Fixed `missing_callback_state` on mobile handoffs and strict cross-site POST browsers, and aligned Site Guard (Route Guard & Action Guard) terminology and `/admin/*` URLs.
- **Security hardening:** Eliminated all polynomial ReDoS patterns in origin/hostname normalization (`stripTrailingChar`), enforced strict HTTPS/loopback & no-credential URL validation on `authOrigin` and `apiOrigin`, applied white-box audit remediations across callback state enforcement, matrix-parameter/encoded-dot route matching, and geo/host header validation, and upgraded dev dependency `vitest` to `^4.1.12`.

## 2.5.0 — 2026-12-21

- Added `requireHardwareKey` enforcement to 23Pass Login helpers (`buildPass23LoginUrl`, `createPass23LoginRequest`, `verifyPass23LoginIdToken`, `exchangePass23LoginCode`) plus `hardware_key_verified`, `email`, `email_verified`, and `records_match_status` (Confirmation of Payee) claims on `Pass23LoginClaims` and `Pass23LoginUserInfo`.
- Added signed webhook verification documentation for **23Pass Verify** (`verifyPass23WebhookSignature` / `X-23Pass-Signature`) alongside **23Pass Identity** webhooks.
- Added Route Guard edge `X-23Pass-CF-AU-VPN` header detection, opt-in `failClosedOnGeoLookupError` enforcement, and cryptographic/OIDC security hardening.
- Removed deprecated planned AU Government DVS option fields (`dvs_check`).

## 2.4.0 — 2026-12-18

- Added **23Pass Identity** Verification Sessions & Signed Webhooks SDK helpers (`createIdentitySession`, `getIdentitySession`, `listIdentitySessions`, `cancelIdentitySession`, `redactIdentitySession`, `verify23PassWebhookSignature`) with planned optional AU Government DVS check fields (`options.dvs_check`).
- Added Cloudflare Workers-safe runtime optimizations and a pluggable `replayStore` interface for distributed `/__23pass/callback` `jti` replay defense.
- Hardened route matching with a linear-time NFA glob matcher (eliminating double-wildcard bugs and ReDoS), hardened Express localhost dev-header gating, and strengthened `RS256` OIDC ID token and `ML-DSA-87` crypto validation.

## 2.3.0 — 2026-12-17

- Added composable **Physical Security Key (FIDO2 / AAL3)** and **4FA** support: \`require_hardware_key\` policy & per-route enforcement, sealed \`hwk\` session claim, \`hardware_key_verified\` verification result, and \`X-23Pass-Hardware-Key\` context header.

## 2.2.0 — 2026-12-17

- Added **23Pass Login** (`"Continue with 23Pass"` OIDC + PKCE `S256`) helpers: `generatePass23PkcePair()`, `buildPass23LoginUrl()`, `createPass23LoginRequest()`, `exchangePass23LoginCode()`, `verifyPass23LoginIdToken()` (cached `RS256` JWKS with automatic key-rotation refresh), and `fetchPass23LoginUserInfo()`.
- Migrated default `PASS23_DEFAULT_AUTH_ORIGIN` to `https://auth.23pass.com`.
- Hardened local session cookies & callbacks: 256-bit keys, `v2pqc.` `AES-256-GCM` sealing, `requirePqc` enforcement, cookie login CSRF defense, dev-cookie gating, audience isolation, 120 s handoff TTL, geo-bound session cookies, scoped session revocation on full profile clear, and `0`-day action-only session TTL support.
- Added configurable age checking (`16+` / `18+` / `21+` / custom + `+ID` verification & Passkey PRF SD-JWT scopes), 1-time admin break-glass access links, and `X-23Pass-Token` / `Authorization: Bearer` header token support.

## 2.1.0 — 2026-12-14

- Added privacy-preserving `/24` (IPv4) & `/48` (IPv6) edge regional & AU VPN subnet caching (`geo-ip.ts`) for bare origin servers and non-Cloudflare CDNs (`trustedGeoProvider: 'auto' | 'edge' | 'cloudflare' | 'vercel' | 'cloudfront' | 'gcp' | 'none'`).
- Added HMAC-SHA256 authenticated integration probe support (`X-23Pass-Probe` on `GET /__23pass/callback`) so the 23Pass Dashboard Status tab can cryptographically verify live middleware wiring with zero public fingerprinting.
- Added `X-23Pass-SDK` client header on `GET /api/v1/policy` syncs for live Dashboard Status telemetry.

## 2.0.0 — 2026-12-14

- Initial open-source release of `@23pass/node` (MIT License).
- Self-contained zero-DNS Route Guard middleware for Express, Next.js (Node & Edge), Hono, Cloudflare Workers, Cloudflare Pages Functions, and standard Web Fetch runtimes.
- Offline NIST FIPS 204 `ML-DSA-87` / `ML-DSA-65` (RFC 9964 `AKP` JWKS) + `Ed25519` / `EdDSA` / `ES256` verification and compact `v2pqc.` `AES-256-GCM` session cookies.
- Live Dashboard policy sync with `ETag` / `304 Not Modified` and stale-while-error fallback.
- Cross-CDN geo spoofing defense (`trustedGeoProvider`), AU VPN ASN revocation, geo-jump cookie revocation, and monotonic identity strength enforcement (`lite < standard < strong`).
- Action Widget server-side verifier (`verifyPass23Token`).
