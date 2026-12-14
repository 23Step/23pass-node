# Changelog

## 2.0.0 — 2026-12-14

- Initial open-source release of `@23pass/node` (MIT License).
- Self-contained zero-DNS Route Guard middleware for Express, Next.js (Node & Edge), Hono, Cloudflare Workers, Cloudflare Pages Functions, and standard Web Fetch runtimes.
- Offline NIST FIPS 204 `ML-DSA-87` / `ML-DSA-65` (RFC 9964 `AKP` JWKS) + `Ed25519` / `EdDSA` / `ES256` verification and compact `v2pqc.` `AES-256-GCM` session cookies.
- Live Dashboard policy sync with `ETag` / `304 Not Modified` and stale-while-error fallback.
- Cross-CDN geo spoofing defense (`trustedGeoProvider`), AU VPN ASN revocation, geo-jump cookie revocation, and monotonic identity strength enforcement (`lite < standard < strong`).
- Action Widget server-side verifier (`verifyPass23Token`).
