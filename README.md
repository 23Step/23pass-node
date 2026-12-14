# @23pass/node — Official 23Pass Node.js & Edge SDK

Official Route Guard middleware and Action Widget token verifier for **[23Pass](https://23pass.com.au)** — verified Australian human identity with zero DNS changes and zero reverse proxy cutover.

Works across **Node.js 18+**, **Express**, **Next.js (Node & Edge)**, **Hono**, **Cloudflare Workers**, **Cloudflare Pages Functions**, **Bun**, and **Deno** using standard Web Crypto APIs.

## Features

- **Zero DNS changes:** Drop middleware into your existing app or Worker without touching nameservers or proxying customer traffic.
- **Live Dashboard route sync:** Polls `GET /api/v1/policy` in the background with `ETag` / `304 Not Modified` caching and stale-while-error resilience on outages.
- **Post-Quantum Cryptography (NIST FIPS 204 `ML-DSA-87`):** Verifies `/__23pass/callback` handoff tokens offline via cached RFC 9964 `AKP` JWKS (plus `Ed25519` / `EdDSA` / `ES256` fallback).
- **Sub-millisecond local sessions:** Seals verified sessions into compact `v2pqc.` `AES-256-GCM` cookies (`< 0.1 ms` verification, zero network round-trips).
- **Instant geo-jump & AU VPN revocation:** Automatically revokes AU-verified cookies if replayed from an overseas IP, conflicting CDN geo headers, or a commercial AU VPN ASN.
- **Monotonic identity strength tiers:** Enforces `lite < standard < strong` assurance levels across SMS, AU Bank, and AU Photo ID lanes.

## Installation

```bash
npm install @23pass/node
# or: pnpm add @23pass/node
# or: yarn add @23pass/node
# or: bun add @23pass/node
```

## Quick Start

Set your keys from the [23Pass Dashboard](https://app.23pass.com.au/admin?tab=quickstart) as environment variables (never commit `PASS23_SECRET_KEY`):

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
import { createHonoMiddleware } from '@23pass/node';

const app = new Hono();

app.use(
  '*',
  createHonoMiddleware({
    siteKey: process.env.PASS23_SITE_KEY!,
    secretKey: process.env.PASS23_SECRET_KEY!,
  }),
);
```

### Action Widget Server Verification (`verifyPass23Token`)

Pair with `@23pass/js` or `<script src="https://auth.23pass.com.au/sdk.js" async defer></script>`:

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

## Security Notes

- **Pin `trustedGeoProvider` behind your CDN/platform** (`'cloudflare' | 'vercel' | 'cloudfront' | 'gcp' | 'none'`) when running on origin servers so untrusted client-forged geo headers are ignored. In default `'auto'` mode, conflicting platform country headers fail closed.
- **Offline callback replay cache (`consumedJtis`):** When `/__23pass/callback` redeems a handoff JWT offline via cached JWKS, replay protection uses a bounded in-memory `Map` per isolate/process. Because handoff JWTs are short-lived (120 s) and bound to a single tenant audience, this protects single-instance and warm edge isolates; for strict globally-atomic single-use guarantees across fleets, use `verifyPass23Token()` (which redeems atomically via `POST /api/v1/verify`).
- See [SECURITY.md](./SECURITY.md) for responsible disclosure.

## Documentation & License

- Full documentation: [https://23pass.com.au/docs](https://23pass.com.au/docs)
- License: [MIT](./LICENSE)
