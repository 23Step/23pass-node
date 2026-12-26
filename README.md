# @23pass/node — Official 23Pass™ Node.js & Edge SDK

Official **23Pass Identity** Verification Sessions & Webhooks client, **Site Guard** (**Route Guard** middleware + **Action Guard** verifier), **23Pass Verify** webhook verifier, and **23Pass™ Login** (`"Continue with 23Pass™"` OIDC + PKCE) SDK for **[23Pass™](https://23pass.com.au)** — verified Australian human identity and drop-in 3FA/4FA with zero DNS changes and zero reverse proxy cutover.

Works across **Node.js 18+**, **Express**, **Next.js (Node & Edge)**, **Hono**, **Cloudflare Workers**, **Cloudflare Pages Functions**, **Bun**, and **Deno** using standard Web Crypto APIs.

## Features

- **Zero DNS changes:** Drop middleware into your existing app or Worker without touching nameservers or proxying customer traffic.
- **23Pass Identity (Verification Sessions API & Signed Webhooks):** Programmable Stripe-Identity-style sessions (`createIdentitySession`, `getIdentitySession`, `listIdentitySessions`, `cancelIdentitySession`, `redactIdentitySession`) plus constant-time `X-23Pass-Signature` (`HMAC-SHA256`) webhook verification (`verify23PassWebhookSignature`).
- **23Pass Verify Signed Webhooks:** Constant-time `verifyPass23WebhookSignature()` with dual-secret rotation grace support and 5-minute replay-window enforcement for `X-23Pass-Signature` Verify webhook deliveries.
- **23Pass™ Login (OIDC + PKCE `S256`):** Built-in `createPass23LoginRequest()`, `exchangePass23LoginCode()`, `verifyPass23LoginIdToken()` (cached `RS256` JWKS verification with automatic key-rotation refresh), and `fetchPass23LoginUserInfo()` — supporting `lite` / `standard` / `strong` assurance, `requireHardwareKey` (FIDO2 USB/NFC · AAL3 / 4FA), `records_match_status`, and optional verified `email` scope (`openid profile email pass23:assurance`).
- **Live Dashboard route sync:** Polls `GET /api/v1/policy` in the background with `ETag` / `304 Not Modified` caching and stale-while-error resilience on outages.
- **Post-Quantum Cryptography (NIST FIPS 204 `ML-DSA-87`):** Verifies `/__23pass/callback` handoff tokens offline via cached RFC 9964 `AKP` JWKS with `requirePqc` enforcement and strict audience + 120 s handoff TTL validation.
- **Sub-millisecond local sessions & header tokens:** Seals verified sessions into 256-bit `v2pqc.` `AES-256-GCM` cookies (`< 0.1 ms` verification) and accepts `X-23Pass-Token` / `Authorization: Bearer` headers for non-browser APIs. Supports `0`-day action-only step-up cookies, configurable age checks (`18+` / custom + `+ID`), scoped session revocation, and 1-time admin break-glass links (`allowBreakGlassUnverified` policy control).
- **Instant geo-jump & AU VPN revocation:** Automatically revokes AU-verified cookies if replayed from an overseas IP, conflicting CDN geo headers, `X-23Pass-CF-AU-VPN`, or a commercial AU VPN ASN.
- **Monotonic identity strength tiers & 4FA:** Enforces `lite < standard < strong` assurance (including `records_match_status` Confirmation of Payee verification for Strong) plus composable FIDO2 Physical Security Key enforcement (`require_hardware_key`).

## Installation

```bash
npm install @23pass/node
# or: pnpm add @23pass/node
# or: yarn add @23pass/node
# or: bun add @23pass/node
```

## Quick Start

Set your keys from the [23Pass Dashboard](https://app.23pass.com.au/admin/quickstart) as environment variables (never commit `PASS23_SECRET_KEY`):

```bash
PASS23_SITE_KEY=pk_live_...
PASS23_SECRET_KEY=sk_live_...
```

### Express / Connect

```ts
import express from 'express';
import { createExpressMiddleware } from '@23pass/node';

const app = express();

app.use(
  createExpressMiddleware({
    siteKey: process.env.PASS23_SITE_KEY!,
    secretKey: process.env.PASS23_SECRET_KEY!,
  }),
);
```

### Next.js (`middleware.ts`)

```ts
import { NextResponse, type NextFetchEvent, type NextRequest } from 'next/server';
import { createNextMiddleware } from '@23pass/node';

const pass23 = createNextMiddleware({
  siteKey: process.env.PASS23_SITE_KEY!,
  secretKey: process.env.PASS23_SECRET_KEY!,
  trustedGeoProvider: 'vercel', // or 'cloudflare' / 'auto'
});

export async function middleware(req: NextRequest, event: NextFetchEvent) {
  const res = await pass23(req, event);
  return res ?? NextResponse.next();
}
```

### Cloudflare Workers

```ts
import { createCloudflareWorkerHandler } from '@23pass/node';

interface Env {
  PASS23_SITE_KEY: string;
  PASS23_SECRET_KEY: string;
}

export default createCloudflareWorkerHandler<Env>({
  config: (env) => ({
    siteKey: env.PASS23_SITE_KEY,
    secretKey: env.PASS23_SECRET_KEY,
  }),
});
```

### Cloudflare Pages Functions (`functions/_middleware.ts`)

```ts
import { createCloudflarePagesMiddleware } from '@23pass/node';

interface Env {
  PASS23_SITE_KEY: string;
  PASS23_SECRET_KEY: string;
}

export const onRequest = createCloudflarePagesMiddleware<Env>((env) => ({
  siteKey: env.PASS23_SITE_KEY,
  secretKey: env.PASS23_SECRET_KEY,
}));
```

### Hono (Node.js, Cloudflare Workers, Bun, Deno)

```ts
import { Hono } from 'hono';
import { createHonoMiddleware, type Pass23HonoVariables } from '@23pass/node';

const app = new Hono<{ Variables: Pass23HonoVariables }>();

app.use(
  '*',
  createHonoMiddleware({
    siteKey: process.env.PASS23_SITE_KEY!,
    secretKey: process.env.PASS23_SECRET_KEY!,
  }),
);

app.get('/admin', (c) => c.json({ verification: c.get('pass23') }));
```

### Action Guard Server Verification (`verifyPass23Token`)

Pair with `@23pass/js` or `<script src="https://auth.23pass.com/sdk.js" async defer></script>`:

```ts
import { verifyPass23Token } from '@23pass/node';

const check = await verifyPass23Token({
  token: req.body['23pass_token'],
  secretKey: process.env.PASS23_SECRET_KEY!,
  expectedHostname: 'your-site.com.au',
  requiredStrength: 'standard',
});

if (!check.valid) {
  return res.status(403).json({ error: check.error ?? '23Pass verification required' });
}
```

### 23Pass Identity (Verification Sessions & Signed Webhooks)

Create hosted or modal Australian identity verification sessions (zero stored IDs under APP 9, unlimited sessions on paid plans) and verify signed `X-23Pass-Signature` webhooks:

```ts
import {
  createIdentitySession,
  getIdentitySession,
  verify23PassWebhookSignature,
} from '@23pass/node';

// 1. Create a Verification Session from your backend (defaults to https://app.23pass.com.au)
const session = await createIdentitySession({
  secretKey: process.env.PASS23_SECRET_KEY!,
  type: 'document_selfie', // 'document_selfie' | 'age_check' | 'bank_and_id' | 'australian_human'
  minAge: 18,
  returnUrl: 'https://your-app.com.au/onboarding/complete',
  webhookUrl: 'https://your-app.com.au/api/webhooks/23pass-identity',
  clientReferenceId: 'user_123',
});
// Redirect user to session.url, or pass { sessionId: session.id, clientSecret: session.client_secret } to @23pass/js

// 2. Verify signed Identity webhook payloads (pass raw unparsed body)
const verified = await verify23PassWebhookSignature({
  rawBody,
  signatureHeader: req.headers['x-23pass-signature'] as string,
  webhookSecret: process.env.PASS23_IDENTITY_WEBHOOK_SECRET!,
});
if (verified.valid) {
  const event = JSON.parse(rawBody) as { type: string; data: { object: { id: string } } };
  if (event.type === 'identity.session.verified') {
    const full = await getIdentitySession({
      secretKey: process.env.PASS23_SECRET_KEY!,
      sessionId: event.data.object.id,
    });
    console.log(full.last_verification_report?.verified_user_id);
  }
}
```

### 23Verify™ Signed Webhooks (`verifyPass23WebhookSignature`)

Verify signed retried webhooks from standalone **23Verify™** (`23verify.com.au`, `X-23Pass-Signature: t=<unix>,v1=<hex>`):

```ts
import { verifyPass23WebhookSignature } from '@23pass/node';

const check = await verifyPass23WebhookSignature(
  rawBody,
  req.headers['x-23pass-signature'] as string,
  process.env.PASS23_VERIFY_WEBHOOK_SECRET!,
);
if (!check.valid) {
  return res.status(401).json({ error: check.reason });
}
```

### 23Pass™ Login ("Continue with 23Pass™" — OIDC + PKCE)

Let verified Australians sign in passwordlessly with a 1-Tap Passkey and receive a privacy-preserving pairwise `sub`, verified `kyc_strength` (`lite`, `standard`, or `strong`), optional FIDO2 `hardware_key_verified`, `records_match_status`, and optional verified `email`:

```ts
import { createPass23LoginRequest, exchangePass23LoginCode } from '@23pass/node';

// 1. Start route: generate PKCE S256 + CSRF state + OIDC nonce
const login = await createPass23LoginRequest({
  clientId: process.env.PASS23_CLIENT_ID!, // p23oidc_...
  redirectUri: 'https://your-app.com.au/api/auth/callback/23pass',
  scope: 'openid profile email pass23:assurance', // include `email` only if your app needs verified email
  minStrength: 'standard', // 'lite' | 'standard' | 'strong'
  requireHardwareKey: false, // set true to enforce FIDO2 USB/NFC security key (AAL3 / 4FA)
});
// Save login.codeVerifier, login.state, login.nonce in httpOnly cookies, then redirect to login.authorizeUrl

// 2. Callback route: verify state, exchange code, and verify RS256 id_token against /.well-known/oidc-jwks.json
const result = await exchangePass23LoginCode({
  clientId: process.env.PASS23_CLIENT_ID!,
  clientSecret: process.env.PASS23_CLIENT_SECRET, // omit for public PKCE clients
  code: req.query.code,
  redirectUri: 'https://your-app.com.au/api/auth/callback/23pass',
  codeVerifier: savedCodeVerifier,
  expectedNonce: savedNonce,
  minStrength: 'standard',
  requireHardwareKey: false,
});

// result.claims -> { sub (pairwise), kyc_verified: true, kyc_strength, hardware_key_verified, records_match_status, email, email_verified, country: 'AU', amr, verified_factors }
```

## TypeScript Support

`@23pass/node` ships strict, built-in TypeScript declarations for both **ESM** (`import`) and **CommonJS** (`require` on Node.js 20.19+ / 22+) across `Node16`, `NodeNext`, `Bundler`, and legacy `Node` module resolution:

- **Express:** Automatically augments global `Express.Request` with `pass23?: Pass23RequestContext` so `req.pass23` is typed in downstream handlers with no manual declaration merging.
- **Hono:** `createHonoMiddleware()` works seamlessly with both untyped `new Hono()` and strictly typed `new Hono<{ Bindings: Env; Variables: Pass23HonoVariables }>()`.
- **Cloudflare Workers & Pages:** `createCloudflareWorkerHandler()` and `createCloudflarePagesMiddleware()` accept native `@cloudflare/workers-types` `Request` and `ExecutionContext` without casts.

## Security Notes

- **Works on any host or CDN (privacy-preserving regional & VPN detection):** On Cloudflare Workers and Pages, native `request.cf` metadata is used directly (`0 ms`). On standard origin servers (Express, Next.js, Hono, VPS, PaaS) or CDNs that do not expose network-type metadata, `@23pass/node` automatically evaluates truncated IPv4 `/24` and IPv6 `/48` prefixes with a 15-minute local LRU cache (`< 0.1 ms` warm, zero raw visitor IPs transmitted, zero lookups on public routes).
- **Configure `trustedGeoProvider` to match your hosting stack:** Defaults to `'auto'`. Use `'edge'` on bare servers/VPS/PaaS without a CDN, `'cloudflare' | 'vercel' | 'cloudfront' | 'gcp'` behind a pinned CDN, or `'none'` to disable regional detection.
- **Pluggable Replay Store (`replayStore`) & Workers Safety:** When `/__23pass/callback` redeems a handoff JWT offline via cached JWKS, replay protection uses a bounded in-memory LRU cache by default and supports a pluggable distributed `replayStore` (e.g. Redis / Cloudflare KV / Durable Objects) for globally-atomic single-use guarantees across fleets.
- **Live Integration Status & Signed Probes:** `@23pass/node` sends `X-23Pass-SDK: @23pass/node/2.6.0` during `/api/v1/policy` syncs and answers HMAC-SHA256 authenticated `X-23Pass-Probe` challenges on `GET /__23pass/callback` so the 23Pass Dashboard **Status** tab and **Quick Start → Verify Your Integration** can cryptographically verify live deployment health (even in Monitor Mode) while silently ignoring unauthenticated probes.
- See [SECURITY.md](./SECURITY.md) for responsible disclosure.

## Documentation & License

- Full documentation: [https://23pass.com.au/docs](https://23pass.com.au/docs)
- License: [MIT](./LICENSE)
