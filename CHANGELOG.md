# Changelog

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
