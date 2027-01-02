import { describe, expect, it } from 'vitest';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { SignJWT, exportJWK, generateKeyPair, type JWK, type JSONWebKeySet } from 'jose';
import {
  Pass23Guard,
  createCloudflarePagesMiddleware,
  createCloudflareWorkerHandler,
  createExpressMiddleware,
  createHonoMiddleware,
  createProbeChallenge,
  mergeProtectedRouteRules,
  signProbeResponseProof,
  verify23PassWebhookSignature,
  verifyPass23Token,
  verifyPass23WebhookSignature,
  type CloudflareExecutionContextLike,
  type CloudflareIncomingRequest,
  type CloudflareRequestCf,
  type KycStrength,
  type Pass23RequestContext,
  type SdkPolicySnapshot,
  type SdkVerificationLane,
} from './index.js';
import {
  fromBase64Url,
  sealEdgeSessionToken,
  toBase64Url,
  unsealEdgeSessionToken,
  verifyEdgeJwt,
} from './crypto.js';
import { parseSdkPolicySnapshot } from './types.js';

const testEncoder = new TextEncoder();

interface TestKeyBundle {
  privateKey: Uint8Array;
  kid: string;
  jwks: JSONWebKeySet;
}

async function generateTestMlDsa87Bundle(): Promise<TestKeyBundle> {
  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const kid = `test-mldsa87-${crypto.randomUUID().slice(0, 8)}`;
  const publicJwk: JWK = {
    kty: 'AKP',
    alg: 'ML-DSA-87',
    kid,
    use: 'sig',
    pub: toBase64Url(publicKey),
  };
  return {
    privateKey: secretKey,
    kid,
    jwks: { keys: [publicJwk] },
  };
}

async function signTestEdgeJwt(
  input: {
    userId: string;
    tenantHostname: string;
    kycLane: SdkVerificationLane;
    kycStrength?: KycStrength;
    hwk?: boolean;
    country: string;
    sessionCountry?: string;
    cbStateHash?: string;
    issuer: string;
    tokenUse?: 'session' | 'callback' | 'sdk_action';
    scopes?: string[];
  },
  bundle: TestKeyBundle,
): Promise<{ token: string }> {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = { alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid };
  const payload: Record<string, unknown> = {
    iss: input.issuer,
    sub: input.userId,
    aud: input.tenantHostname.toLowerCase(),
    jti: crypto.randomUUID(),
    iat: nowSec,
    exp: nowSec + 3600,
    kyc_verified: true,
    kyc_lane: input.kycLane,
    country: input.country.toUpperCase(),
  };
  if (input.kycStrength) payload.kyc_strength = input.kycStrength;
  if (input.hwk) payload.hwk = true;
  if (input.sessionCountry) payload.session_country = input.sessionCountry.toUpperCase();
  if (input.cbStateHash) payload.cb_state_hash = input.cbStateHash;
  if (input.tokenUse) payload.token_use = input.tokenUse;
  if (input.scopes) payload.scopes = input.scopes;

  const signingInput = `${toBase64Url(testEncoder.encode(JSON.stringify(header)))}.${toBase64Url(testEncoder.encode(JSON.stringify(payload)))}`;
  const sig = ml_dsa87.sign(testEncoder.encode(signingInput), bundle.privateKey);
  return { token: `${signingInput}.${toBase64Url(sig)}` };
}

function makeCfRequest(
  url: string,
  init: RequestInit | undefined,
  cf: CloudflareRequestCf,
): CloudflareIncomingRequest {
  const req = new Request(url, init);
  Object.defineProperty(req, 'cf', {
    value: cf,
    enumerable: true,
    configurable: true,
  });
  return req as CloudflareIncomingRequest;
}

describe('@23pass/node Route Guard Middleware & Action Guard Verifier', () => {
  it('syncs live policy via ETag, enforces selective routes, redeems ML-DSA-87 callback offline, and revokes on geo jump', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com.au';
    const siteKey = 'pk_live_test_site';
    const secretKey = 'sk_live_test_secret_1234567890';
    let policyFetches = 0;

    const policyPayload = {
      version: 1,
      site_key: siteKey,
      hostname: 'portal.example.com.au',
      display_name: 'Example Portal',
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [
        { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'auto' },
        { pattern: '/checkout/*', methods: ['GET'], gate_policy: 'foreign_only', unauth_action: 'redirect' },
        { pattern: '/api/checkout', methods: ['POST'], gate_policy: 'foreign_only', unauth_action: 'json_401' },
      ],
      gate_policy: 'foreign_only',
      min_identity_strength: 'standard',
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: true,
      fail_open: false,
      allowed_bot_categories: ['Search Engine Crawler'],
      bypass_paths: ['/health'],
      ip_allowlist: ['203.0.113.10'],
      auth_origin: authOrigin,
      jwks: bundle.jwks,
      au_vpn_asns: [9009],
      updated_at: new Date().toISOString(),
    };

    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === `${authOrigin}/api/v1/policy`) {
        policyFetches += 1;
        expect((init?.headers as Record<string, string>)['Authorization']).toBe(`Bearer ${secretKey}`);
        return new Response(JSON.stringify(policyPayload), {
          status: 200,
          headers: { 'Content-Type': 'application/json', ETag: '"etag-v1"' },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    const guard = new Pass23Guard({
      siteKey,
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      fetchImpl: fakeFetch,
    });

    // 1. Unmatched public page passes straight through in <0.1 ms
    const pub = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/pricing', {
        headers: { 'CF-IPCountry': 'US', Accept: 'text/html' },
      }),
    );
    expect(pub.action).toBe('allow');
    if (pub.action === 'allow') expect(pub.context.decision).toBe('unmatched_passthrough');

    // 2. Domestic AU residential visitor on foreign_only /checkout/start passes silently
    const auFast = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/checkout/start', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(auFast.action).toBe('allow');
    if (auFast.action === 'allow') expect(auFast.context.decision).toBe('domestic_fastpath');

    // 3. Overseas POST to /api/checkout gets 401 JSON (never broken 302)
    const foreignApi = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/api/checkout', {
        method: 'POST',
        headers: { 'CF-IPCountry': 'US', Accept: 'application/json' },
      }),
    );
    expect(foreignApi.action).toBe('respond');
    if (foreignApi.action === 'respond') {
      expect(foreignApi.response.status).toBe(401);
      const body = (await foreignApi.response.json()) as { verify_url: string };
      expect(body.verify_url).toContain(`${authOrigin}/verify`);
    }

    // 4. Unverified GET /admin/users redirects 302 to auth.23pass.com.au/verify with reason=all_traffic
    const unauthAdmin = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/admin/users', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(unauthAdmin.action).toBe('respond');
    if (unauthAdmin.action === 'respond') {
      expect(unauthAdmin.response.status).toBe(302);
      const loc = unauthAdmin.response.headers.get('Location') ?? '';
      expect(loc).toContain(`${authOrigin}/verify`);
      expect(loc).toContain('reason=all_traffic');
    }

    // 4b. AU VPN visitor hitting an all_traffic route still receives reason=all_traffic (never au_vpn)
    const unauthAdminVpn = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/admin/users', {
        headers: { 'CF-IPCountry': 'AU', 'X-23Pass-CF-ASN': '9009', Accept: 'text/html' },
      }),
    );
    expect(unauthAdminVpn.action).toBe('respond');
    if (unauthAdminVpn.action === 'respond') {
      expect(unauthAdminVpn.response.status).toBe(302);
      const loc = unauthAdminVpn.response.headers.get('Location') ?? '';
      expect(loc).toContain('reason=all_traffic');
      expect(loc).not.toContain('reason=au_vpn');
    }

    // 5. Redeem ML-DSA-87 callback handoff offline via cached JWKS -> seals 30-day AES-256-GCM cookie
    // Helper: trigger a gated browser navigation to obtain the HMAC-signed __Host-23pass_cb_state cookie
    const obtainCbState = async (
      targetGuard: Pass23Guard,
      gatedUrl: string,
      extraHeaders: Record<string, string> = {},
    ): Promise<{ cookie: string; cbStateHash: string | undefined }> => {
      const res = await targetGuard.evaluateRequest(
        new Request(gatedUrl, {
          headers: { Accept: 'text/html', 'CF-IPCountry': 'US', ...extraHeaders },
        }),
      );
      if (res.action !== 'respond') return { cookie: '', cbStateHash: undefined };
      const cookie =
        res.response.headers
          .getSetCookie()
          .find((c) => c.startsWith('__Host-23pass_cb_state='))
          ?.split(';')[0] ?? '';
      const loc = res.response.headers.get('Location');
      const cbStateHash = loc ? (new URL(loc).searchParams.get('cb_state_hash') ?? undefined) : undefined;
      return { cookie, cbStateHash };
    };

    const { cookie: validStateCookie, cbStateHash: validCbStateHash } = await obtainCbState(
      guard,
      'https://portal.example.com.au/admin/users',
    );
    expect(validStateCookie).toContain('__Host-23pass_cb_state=');
    expect(validCbStateHash).toBeTruthy();

    const minted = await signTestEdgeJwt(
      {
        userId: 'usr-au-42',
        tenantHostname: 'portal.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: validCbStateHash,
      },
      bundle,
    );

    // Browser callback WITHOUT __Host-23pass_cb_state cookie is rejected 403 (Login CSRF defense)
    const noStateCb = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ pass_token: minted.token, next: '/admin/users' }).toString(),
      }),
    );
    expect(noStateCb.action).toBe('respond');
    if (noStateCb.action === 'respond') {
      expect(noStateCb.response.status).toBe(403);
      expect(await noStateCb.response.json()).toMatchObject({ code: 'missing_callback_state' });
    }

    const cbRes = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: validStateCookie,
        },
        body: new URLSearchParams({ pass_token: minted.token, next: '/admin/users' }).toString(),
      }),
    );
    expect(cbRes.action).toBe('respond');
    let cookiePair = '';
    if (cbRes.action === 'respond') {
      expect(cbRes.response.status).toBe(303);
      expect(cbRes.response.headers.get('Location')).toBe('/admin/users');
      const setCookie =
        cbRes.response.headers
          .getSetCookie()
          .find((c) => c.startsWith('__Host-23pass_session=')) ?? '';
      expect(setCookie).toContain('__Host-23pass_session=v2pqc.');
      expect(setCookie).toContain('Max-Age=2592000'); // 30 days
      cookiePair = setCookie.split(';')[0]!;
    }

    // 6. Replaying the same one-time callback token is blocked
    const replayCb = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: validStateCookie,
        },
        body: new URLSearchParams({ pass_token: minted.token, next: '/admin/users' }).toString(),
      }),
    );
    expect(replayCb.action).toBe('respond');
    if (replayCb.action === 'respond') {
      expect(replayCb.response.status).toBe(403);
    }

    // 7. Subsequent request with the 30-day cookie passes locally in <0.1 ms (zero network calls!)
    const verifiedAdmin = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/admin/users', {
        headers: { Cookie: cookiePair, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(verifiedAdmin.action).toBe('allow');
    if (verifiedAdmin.action === 'allow') {
      expect(verifiedAdmin.context.verified).toBe(true);
      expect(verifiedAdmin.context.decision).toBe('verified_cookie');
      expect(verifiedAdmin.context.userId).toBe('usr-au-42');
    }

    // 8. Stolen cookie replayed from overseas (RU) is IMMEDIATELY revoked despite 30-day TTL!
    const stolenCookie = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/admin/users', {
        headers: { Cookie: cookiePair, 'CF-IPCountry': 'RU', Accept: 'text/html' },
      }),
    );
    expect(stolenCookie.action).toBe('respond');
    if (stolenCookie.action === 'respond') {
      expect(stolenCookie.response.status).toBe(302);
    }

    expect(policyFetches).toBe(1);
  });

  it('supports fail-open when policy cannot be fetched on cold start', async () => {
    const guard = new Pass23Guard({
      siteKey: 'pk_live_offline',
      secretKey: 'sk_live_offline_secret_1234',
      failOpen: true,
      fetchImpl: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    const res = await guard.evaluateRequest(new Request('https://shop.example.com.au/checkout'));
    expect(res.action).toBe('allow');
    if (res.action === 'allow') {
      expect(res.context.decision).toBe('fail_open');
      expect(res.context.failOpenState).toBe('triggered');
    }
  });

  it('adapts cleanly to Express middleware and Action Guard verifyPass23Token', async () => {
    const middleware = createExpressMiddleware({
      siteKey: 'pk_live_express',
      secretKey: 'sk_live_express_secret_1234',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'auto' }],
      },
    });

    let nextCalled = false;
    const req = {
      method: 'GET',
      originalUrl: '/public',
      protocol: 'https',
      headers: { host: 'app.example.com.au' },
    };
    const res = { statusCode: 200, setHeader() {}, end() {} };
    await middleware(req, res, () => {
      nextCalled = true;
    });
    expect(nextCalled).toBe(true);

    const verified = await verifyPass23Token({
      token: 'valid.jwt.token',
      secretKey: 'sk_live_express_secret_1234',
      fetchImpl: async () =>
        new Response(JSON.stringify({ valid: true, country: 'AU', kyc_lane: 'default_id_sms' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    expect(verified.valid).toBe(true);
    expect(verified.country).toBe('AU');
  });

  it('natively supports Cloudflare Workers request.cf signals, verified bots, ctx.waitUntil ETag sync, and Pages middleware', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const siteKey = 'pk_live_cf_worker';
    const secretKey = 'sk_live_cf_worker_secret_1234';
    let policyCalls = 0;
    let seenIfNoneMatch: string | null = null;
    let originCalls = 0;
    const originHeadersHistory: Headers[] = [];

    const policySnapshot = {
      version: 1,
      site_key: siteKey,
      hostname: 'edge.example.com.au',
      display_name: 'Edge Example',
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [
        { pattern: '/checkout/*', methods: ['GET'], gate_policy: 'foreign_only', unauth_action: 'redirect' },
        { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'auto' },
      ],
      gate_policy: 'foreign_only',
      min_identity_strength: 'standard',
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: true,
      fail_open: false,
      allowed_bot_categories: ['Search Engine Crawler'],
      bypass_paths: ['/health'],
      ip_allowlist: [],
      auth_origin: authOrigin,
      jwks: { keys: [] },
      au_vpn_asns: [9009],
      updated_at: new Date().toISOString(),
    };

    const policyFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      expect(url).toBe(`${authOrigin}/api/v1/policy`);
      policyCalls += 1;
      const headers = (init?.headers ?? {}) as Record<string, string>;
      if (headers['If-None-Match']) {
        seenIfNoneMatch = headers['If-None-Match'];
        return new Response(null, { status: 304, headers: { ETag: '"cf-etag-1"' } });
      }
      return new Response(JSON.stringify(policySnapshot), {
        status: 200,
        headers: { 'Content-Type': 'application/json', ETag: '"cf-etag-1"' },
      });
    };

    const upstreamFetch: typeof fetch = async (input) => {
      originCalls += 1;
      const req = input instanceof Request ? input : new Request(String(input));
      originHeadersHistory.push(req.headers);
      return new Response('origin-ok', { status: 200 });
    };

    interface WorkerEnv {
      PASS23_SITE_KEY: string;
      PASS23_SECRET_KEY: string;
    }

    const worker = createCloudflareWorkerHandler<WorkerEnv>({
      config: (env) => ({
        siteKey: env.PASS23_SITE_KEY,
        secretKey: env.PASS23_SECRET_KEY,
        authOrigin,
        policySyncIntervalMs: 1,
        fetchImpl: policyFetch,
      }),
      forwardContextHeaders: true,
      fetchImpl: upstreamFetch,
    });

    const waitUntilPromises: Promise<unknown>[] = [];
    const ctx: CloudflareExecutionContextLike = {
      waitUntil(promise: Promise<unknown>) {
        // Verify receiver binding is preserved (no destructuring!)
        expect(this).toBe(ctx);
        waitUntilPromises.push(promise);
      },
    };
    const env: WorkerEnv = { PASS23_SITE_KEY: siteKey, PASS23_SECRET_KEY: secretKey };

    // 1. Clean AU residential visitor via request.cf (no CF-IPCountry header needed) -> passes to origin
    const auRes = await worker.fetch(
      makeCfRequest('https://edge.example.com.au/checkout/cart', { headers: { Accept: 'text/html' } }, { country: 'AU', asn: 1221 }),
      env,
      ctx,
    );
    expect(auRes.status).toBe(200);
    expect(await auRes.text()).toBe('origin-ok');
    expect(originCalls).toBe(1);
    expect(originHeadersHistory.at(-1)?.get('X-23Pass-Decision')).toBe('domestic_fastpath');
    expect(originHeadersHistory.at(-1)?.get('X-23Pass-Country')).toBe('AU');

    // 2. Commercial AU VPN ASN via request.cf.asn -> blocked/redirected with reason=au_vpn (never hits origin)
    await new Promise((r) => setTimeout(r, 5));
    const vpnRes = await worker.fetch(
      makeCfRequest('https://edge.example.com.au/checkout/cart', { headers: { Accept: 'text/html' } }, { country: 'AU', asn: 9009 }),
      env,
      ctx,
    );
    expect(vpnRes.status).toBe(302);
    expect(vpnRes.headers.get('Location')).toContain('reason=au_vpn');
    expect(originCalls).toBe(1);

    // Wait for background ETag refresh scheduled via ctx.waitUntil()
    expect(waitUntilPromises.length).toBeGreaterThanOrEqual(1);
    await Promise.all(waitUntilPromises);
    expect(seenIfNoneMatch).toBe('"cf-etag-1"');
    expect(policyCalls).toBeGreaterThanOrEqual(2);

    // 3. Verified Search Engine Crawler on foreign_only route -> allowed with verified_bot decision
    const botRes = await worker.fetch(
      makeCfRequest(
        'https://edge.example.com.au/checkout/cart',
        { headers: { Accept: 'text/html' } },
        { country: 'US', asn: 15169, verifiedBotCategory: 'Search Engine Crawler' },
      ),
      env,
      ctx,
    );
    expect(botRes.status).toBe(200);
    expect(originHeadersHistory.at(-1)?.get('X-23Pass-Decision')).toBe('verified_bot');

    // 4. Verified bot MUST NOT bypass an all_traffic Vault route (/admin/*)
    const botAdminRes = await worker.fetch(
      makeCfRequest(
        'https://edge.example.com.au/admin/panel',
        { headers: { Accept: 'text/html' } },
        { country: 'US', asn: 15169, verifiedBotCategory: 'Search Engine Crawler' },
      ),
      env,
      ctx,
    );
    expect(botAdminRes.status).toBe(302);
    expect(botAdminRes.headers.get('Location')).toContain('reason=all_traffic');

    // 5. Cloudflare Pages Functions middleware populates context.data.pass23 and respects context.waitUntil
    const pagesMiddleware = createCloudflarePagesMiddleware<WorkerEnv>((e) => ({
      siteKey: e.PASS23_SITE_KEY,
      secretKey: e.PASS23_SECRET_KEY,
      authOrigin,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'edge.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/checkout/*', methods: ['GET'], gate_policy: 'foreign_only', unauth_action: 'redirect' }],
        au_vpn_asns: [9009],
      },
    }));

    const pagesData: Record<string, unknown> = {};
    let nextCalled = false;
    const pagesAllow = await pagesMiddleware({
      request: makeCfRequest(
        'https://edge.example.com.au/checkout/pay',
        { headers: { Accept: 'text/html' } },
        { country: 'AU', asn: 1221 },
      ),
      env,
      data: pagesData,
      waitUntil() {},
      async next() {
        nextCalled = true;
        return new Response('pages-ok', { status: 200 });
      },
    });
    expect(nextCalled).toBe(true);
    expect(pagesAllow.status).toBe(200);
    expect((pagesData.pass23 as Pass23RequestContext).decision).toBe('domestic_fastpath');

    let blockedNextCalled = false;
    const pagesBlocked = await pagesMiddleware({
      request: makeCfRequest(
        'https://edge.example.com.au/checkout/pay',
        { headers: { Accept: 'text/html' } },
        { country: 'US', asn: 15169 },
      ),
      env,
      data: {},
      waitUntil() {},
      async next() {
        blockedNextCalled = true;
        return new Response('should-not-run', { status: 200 });
      },
    });
    expect(blockedNextCalled).toBe(false);
    expect(pagesBlocked.status).toBe(302);
  });

  it('safely honors X-Forwarded-Host/Proto behind reverse proxies without allowing host spoofing, and supports Hono-on-Workers env factory', async () => {
    const honoMw = createHonoMiddleware({
      siteKey: 'pk_live_hono_proxy',
      secretKey: 'sk_live_hono_proxy_secret_1234',
      authOrigin: 'https://auth.23pass.com.au',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'redirect' }],
      },
    });

    // 1. Reverse-proxied Cloud Run request with X-Forwarded-Host matching tenant hostname
    const proxiedReq = new Request('http://pass23-app-xyz.a.run.app/admin/sites?tab=1', {
      headers: {
        Accept: 'text/html',
        'X-Forwarded-Host': 'app.example.com.au',
        'X-Forwarded-Proto': 'https',
        'CF-IPCountry': 'AU',
      },
    });
    const proxiedRes = await honoMw(
      { req: { raw: proxiedReq }, set() {} },
      async () => {},
    );
    expect(proxiedRes).toBeInstanceOf(Response);
    const proxiedLocation = proxiedRes?.headers.get('Location') ?? '';
    const proxiedReturnTo = new URL(proxiedLocation).searchParams.get('return_to');
    expect(proxiedReturnTo).toBe('https://app.example.com.au/admin/sites?tab=1');

    // 2. Spoofed X-Forwarded-Host NOT matching tenant hostname MUST be ignored
    const spoofedReq = new Request('https://app.example.com.au/admin/sites', {
      headers: {
        Accept: 'text/html',
        'X-Forwarded-Host': 'evil.attacker.example',
        'X-Forwarded-Proto': 'http',
        'CF-IPCountry': 'US',
      },
    });
    const spoofedRes = await honoMw(
      { req: { raw: spoofedReq }, set() {} },
      async () => {},
    );
    expect(spoofedRes).toBeInstanceOf(Response);
    const spoofedLocation = spoofedRes?.headers.get('Location') ?? '';
    const spoofedReturnTo = new URL(spoofedLocation).searchParams.get('return_to');
    expect(spoofedReturnTo).toBe('https://app.example.com.au/admin/sites');

    // 3. Hono-on-Workers env factory resolves per-request c.env and uses c.executionCtx.waitUntil
    interface HonoWorkerEnv {
      PASS23_SITE_KEY: string;
      PASS23_SECRET_KEY: string;
    }
    const workerHonoMw = createHonoMiddleware<HonoWorkerEnv>((c) => ({
      siteKey: c.env.PASS23_SITE_KEY,
      secretKey: c.env.PASS23_SECRET_KEY,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/checkout/*', methods: ['GET'], gate_policy: 'foreign_only', unauth_action: 'redirect' }],
      },
    }));

    let storedContext: unknown = null;
    let nextCalled = false;
    const honoCfReq = makeCfRequest(
      'https://app.example.com.au/checkout/start',
      { headers: { Accept: 'text/html' } },
      { country: 'AU', asn: 1221 },
    );
    const execCtx: CloudflareExecutionContextLike = {
      waitUntil() {},
    };
    const res = await workerHonoMw(
      {
        env: { PASS23_SITE_KEY: 'pk_live_hono_w', PASS23_SECRET_KEY: 'sk_live_hono_w_12345678' },
        req: { raw: honoCfReq },
        executionCtx: execCtx,
        set(_k, v) {
          storedContext = v;
        },
      },
      async () => {
        nextCalled = true;
      },
    );
    expect(res).toBeUndefined();
    expect(nextCalled).toBe(true);
    expect((storedContext as Pass23RequestContext).decision).toBe('domestic_fastpath');
  });

  it('blocks silent domestic_fastpath, monitor_pass, and sdk_action tokens at /__23pass/callback (offline JWKS and remote fallback)', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com.au';

    const localGuard = new Pass23Guard({
      siteKey: 'pk_live_cb_hardened',
      secretKey: 'sk_live_cb_hardened_1234',
      authOrigin,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'portal.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'auto' }],
        jwks: bundle.jwks,
      },
    });

    const fastpathToken = await signTestEdgeJwt(
      {
        userId: 'au_domestic_fastpath',
        tenantHostname: 'portal.example.com.au',
        kycLane: 'domestic_fastpath',
        kycStrength: 'lite',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'sdk_action',
      },
      bundle,
    );
    const monitorToken = await signTestEdgeJwt(
      {
        userId: 'monitor_observer',
        tenantHostname: 'portal.example.com.au',
        kycLane: 'monitor_pass',
        kycStrength: 'lite',
        country: 'US',
        issuer: authOrigin,
        tokenUse: 'sdk_action',
      },
      bundle,
    );
    const sdkActionHumanToken = await signTestEdgeJwt(
      {
        userId: 'usr-action-only',
        tenantHostname: 'portal.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'sdk_action',
      },
      bundle,
    );

    for (const badToken of [fastpathToken.token, monitorToken.token, sdkActionHumanToken.token]) {
      const res = await localGuard.evaluateRequest(
        new Request('https://portal.example.com.au/__23pass/callback', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ pass_token: badToken, next: '/admin/panel' }).toString(),
        }),
      );
      expect(res.action).toBe('respond');
      if (res.action === 'respond') {
        expect(res.response.status).toBe(403);
        expect(res.response.headers.get('Set-Cookie')).toBeNull();
        const body = (await res.response.json()) as { code?: string };
        expect(body.code).toBe('invalid_token_lane');
      }
    }

    // Remote verify fallback (no JWKS cached) passes required_strength='lite' and rejects domestic_fastpath / sdk_action
    let seenRequiredStrength: string | undefined;
    const remoteGuard = new Pass23Guard({
      siteKey: 'pk_live_cb_remote',
      secretKey: 'sk_live_cb_remote_1234',
      authOrigin,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'portal.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'auto' }],
      },
      fetchImpl: async (_input, init) => {
        const reqBody = JSON.parse(String(init?.body ?? '{}')) as { required_strength?: string };
        seenRequiredStrength = reqBody.required_strength;
        return new Response(
          JSON.stringify({
            valid: true,
            user_id: 'au_domestic_fastpath',
            jti: 'jti-remote-fast',
            country: 'AU',
            kyc_lane: 'domestic_fastpath',
            token_use: 'sdk_action',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      },
    });
    const remoteCb = await remoteGuard.evaluateRequest(
      new Request('https://portal.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ pass_token: 'tok_fast', next: '/admin' }).toString(),
      }),
    );
    expect(seenRequiredStrength).toBe('lite');
    expect(remoteCb.action).toBe('respond');
    if (remoteCb.action === 'respond') {
      expect(remoteCb.response.status).toBe(403);
      expect(remoteCb.response.headers.get('Set-Cookie')).toBeNull();
    }
  });

  it('defends against cross-CDN CF-IPCountry spoofing, supports trustedGeoProvider, and prevents VPN ASN masking', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com.au';

    const autoGuard = new Pass23Guard({
      siteKey: 'pk_live_geo_auto',
      secretKey: 'sk_live_geo_auto_1234',
      authOrigin,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'shop.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [
          { pattern: '/checkout/*', methods: ['GET'], gate_policy: 'foreign_only', unauth_action: 'redirect' },
        ],
        block_au_vpns: true,
        au_vpn_asns: [9009],
        jwks: bundle.jwks,
      },
    });

    // 1. Forged CF-IPCountry: AU alongside real X-Vercel-IP-Country: US fails closed (no domestic_fastpath)
    const spoofedFastpath = await autoGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: {
          'CF-IPCountry': 'AU',
          'X-Vercel-IP-Country': 'US',
          Accept: 'text/html',
        },
      }),
    );
    expect(spoofedFastpath.action).toBe('respond');
    if (spoofedFastpath.action === 'respond') {
      expect(spoofedFastpath.response.status).toBe(302);
    }

    // 2. Stolen AU session cookie replayed from RU with forged CF-IPCountry: AU still triggers geo-jump revocation
    const geoGate = await autoGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: { 'CF-IPCountry': 'US', Accept: 'text/html' },
      }),
    );
    const geoStateCookie =
      geoGate.action === 'respond'
        ? geoGate.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state='))
            ?.split(';')[0] ?? ''
        : '';
    const geoCbStateHash =
      geoGate.action === 'respond'
        ? new URL(geoGate.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? undefined
        : undefined;
    const minted = await signTestEdgeJwt(
      {
        userId: 'usr-au-geo-1',
        tenantHostname: 'shop.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: geoCbStateHash,
      },
      bundle,
    );
    const cb = await autoGuard.evaluateRequest(
      new Request('https://shop.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: geoStateCookie,
        },
        body: new URLSearchParams({ pass_token: minted.token, next: '/checkout/start' }).toString(),
      }),
    );
    expect(cb.action).toBe('respond');
    const cookiePair =
      cb.action === 'respond'
        ? (cb.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_session=')) ?? ''
          ).split(';')[0]!
        : '';
    expect(cookiePair).toContain('__Host-23pass_session=v2pqc.');

    const spoofedGeoJump = await autoGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: {
          Cookie: cookiePair,
          'CF-IPCountry': 'AU',
          'X-Vercel-IP-Country': 'RU',
          Accept: 'text/html',
        },
      }),
    );
    expect(spoofedGeoJump.action).toBe('respond');
    if (spoofedGeoJump.action === 'respond') {
      expect(spoofedGeoJump.response.status).toBe(302);
    }

    // 3. Forged benign X-23Pass-CF-ASN: 1221 cannot mask real VPN X-Client-ASN: 9009
    //    (evaluated with trusted native Cloudflare request.cf.country='AU'; bare unverified CF-IPCountry: AU in auto mode fails closed as geo_unverified)
    const maskedVpn = await autoGuard.evaluateRequest(
      makeCfRequest(
        'https://shop.example.com.au/checkout/start',
        {
          headers: {
            'X-23Pass-CF-ASN': '1221',
            'X-Client-ASN': '9009',
            Accept: 'text/html',
          },
        },
        { country: 'AU' },
      ),
    );
    expect(maskedVpn.action).toBe('respond');
    if (maskedVpn.action === 'respond') {
      expect(maskedVpn.response.status).toBe(302);
      expect(maskedVpn.response.headers.get('Location')).toContain('reason=au_vpn');
    }

    // 3b. Bare spoofed CF-IPCountry: AU in auto mode without native request.cf or edge geo fails closed (MED-09)
    const unverifiedAutoAu = await autoGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: {
          'CF-IPCountry': 'AU',
          Accept: 'text/html',
        },
      }),
    );
    expect(unverifiedAutoAu.action).toBe('respond');
    if (unverifiedAutoAu.action === 'respond') {
      expect(unverifiedAutoAu.response.status).toBe(302);
      expect(unverifiedAutoAu.response.headers.get('Location')).toContain('reason=geo_unverified');
    }

    // 4. Explicit trustedGeoProvider: 'vercel' ignores CF-IPCountry completely
    const vercelGuard = new Pass23Guard({
      siteKey: 'pk_live_geo_vercel',
      secretKey: 'sk_live_geo_vercel_1234',
      authOrigin,
      trustedGeoProvider: 'vercel',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'shop.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [
          { pattern: '/checkout/*', methods: ['GET'], gate_policy: 'foreign_only', unauth_action: 'redirect' },
        ],
      },
    });
    const cfHeaderIgnoredOnVercel = await vercelGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(cfHeaderIgnoredOnVercel.action).toBe('respond');
    if (cfHeaderIgnoredOnVercel.action === 'respond') {
      expect(cfHeaderIgnoredOnVercel.response.status).toBe(302);
    }

    const realVercelAu = await vercelGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: { 'X-Vercel-IP-Country': 'AU', Accept: 'text/html' },
      }),
    );
    expect(realVercelAu.action).toBe('allow');
    if (realVercelAu.action === 'allow') {
      expect(realVercelAu.context.decision).toBe('domestic_fastpath');
    }

    // 5. trustedGeoProvider: 'none' ignores all untrusted geo headers
    const bareOriginGuard = new Pass23Guard({
      siteKey: 'pk_live_geo_none',
      secretKey: 'sk_live_geo_none_1234',
      authOrigin,
      trustedGeoProvider: 'none',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'shop.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [
          { pattern: '/checkout/*', methods: ['GET'], gate_policy: 'foreign_only', unauth_action: 'redirect' },
        ],
      },
    });
    const bareRes = await bareOriginGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: { 'CF-IPCountry': 'AU', 'X-Vercel-IP-Country': 'AU', Accept: 'text/html' },
      }),
    );
    expect(bareRes.action).toBe('respond');
    if (bareRes.action === 'respond') {
      expect(bareRes.response.status).toBe(302);
    }
  });

  it('enforces monotonic identity strength across lite_bank, default_id_sms, and strong_id_sms_bank lanes', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com.au';

    const guard = new Pass23Guard({
      siteKey: 'pk_live_strength_tiers',
      secretKey: 'sk_live_strength_tiers_1234',
      authOrigin,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'bank.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [
          { pattern: '/lite/*', methods: [], gate_policy: 'all_traffic', min_identity_strength: 'lite', unauth_action: 'redirect' },
          { pattern: '/standard/*', methods: [], gate_policy: 'all_traffic', min_identity_strength: 'standard', unauth_action: 'redirect' },
          { pattern: '/vault/*', methods: [], gate_policy: 'all_traffic', min_identity_strength: 'strong', unauth_action: 'redirect' },
        ],
        jwks: bundle.jwks,
      },
    });

    // 1. lite_bank handoff works on /lite/* but is blocked on /standard/* and /vault/*
    const liteGate = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/lite/home', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    const liteStateCookie =
      liteGate.action === 'respond'
        ? liteGate.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state='))
            ?.split(';')[0] ?? ''
        : '';
    const liteCbStateHash =
      liteGate.action === 'respond'
        ? new URL(liteGate.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? undefined
        : undefined;
    const liteBankToken = await signTestEdgeJwt(
      {
        userId: 'usr-lite-bank',
        tenantHostname: 'bank.example.com.au',
        kycLane: 'lite_bank',
        kycStrength: 'lite',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: liteCbStateHash,
      },
      bundle,
    );
    const liteCb = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: liteStateCookie,
        },
        body: new URLSearchParams({ pass_token: liteBankToken.token, next: '/lite/home' }).toString(),
      }),
    );
    expect(liteCb.action).toBe('respond');
    const liteCookie =
      liteCb.action === 'respond'
        ? (liteCb.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_session=')) ?? ''
          ).split(';')[0]!
        : '';
    expect(liteCookie).toContain('__Host-23pass_session=v2pqc.');

    const liteOk = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/lite/home', {
        headers: { Cookie: liteCookie, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(liteOk.action).toBe('allow');

    const liteDeniedStandard = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/standard/account', {
        headers: { Cookie: liteCookie, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(liteDeniedStandard.action).toBe('respond');
    let strongStateCookie = '';
    let strongCbStateHash: string | undefined;
    if (liteDeniedStandard.action === 'respond') {
      expect(liteDeniedStandard.response.status).toBe(302);
      strongStateCookie =
        liteDeniedStandard.response.headers
          .getSetCookie()
          .find((c) => c.startsWith('__Host-23pass_cb_state='))
          ?.split(';')[0] ?? '';
      const loc = liteDeniedStandard.response.headers.get('Location');
      strongCbStateHash = loc ? (new URL(loc).searchParams.get('cb_state_hash') ?? undefined) : undefined;
    }

    // 2. strong_id_sms_bank satisfies all three tiers
    const strongToken = await signTestEdgeJwt(
      {
        userId: 'usr-strong-1',
        tenantHostname: 'bank.example.com.au',
        kycLane: 'strong_id_sms_bank',
        kycStrength: 'strong',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: strongCbStateHash,
      },
      bundle,
    );
    const strongCb = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: strongStateCookie,
        },
        body: new URLSearchParams({ pass_token: strongToken.token, next: '/vault/keys' }).toString(),
      }),
    );
    const strongCookie =
      strongCb.action === 'respond'
        ? (strongCb.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_session=')) ?? ''
          ).split(';')[0]!
        : '';

    const vaultOk = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/vault/keys', {
        headers: { Cookie: strongCookie, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(vaultOk.action).toBe('allow');
    if (vaultOk.action === 'allow') {
      expect(vaultOk.context.strength).toBe('strong');
      expect(vaultOk.context.lane).toBe('strong_id_sms_bank');
    }
  });

  it('uses cached /24 & /48 Edge POST /api/v1/geo lookups to defeat header spoofing, catch AU VPNs on Vercel, and preserve 0-RTT on Cloudflare Workers', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const geoToken = 'g1.eyJzayI6InBrX2xpdmVfZ2VvIn0.test-signature-123456';
    const geoRequests: Array<{ prefix: string; auth: string | null }> = [];
    let geoDown = false;

    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === `${authOrigin}/api/v1/policy`) {
        return new Response(
          JSON.stringify({
            version: 1,
            site_key: 'pk_live_edge_geo',
            hostname: 'shop.example.com.au',
            display_name: 'Edge Geo Shop',
            status: 'active',
            mode: 'enforce',
            route_strategy: 'protect_listed',
            protected_routes: [
              { pattern: '/checkout/*', methods: ['GET'], gate_policy: 'foreign_only', unauth_action: 'redirect' },
            ],
            gate_policy: 'foreign_only',
            min_identity_strength: 'standard',
            session_ttl_days: 30,
            block_au_vpns: true,
            allow_verified_bots: true,
            fail_open: false,
            allowed_bot_categories: ['Search Engine Crawler'],
            bypass_paths: ['/health'],
            ip_allowlist: [],
            auth_origin: authOrigin,
            jwks: { keys: [] },
            au_vpn_asns: [9009],
            geo_token: geoToken,
            updated_at: new Date().toISOString(),
          }),
          { status: 200, headers: { 'Content-Type': 'application/json', ETag: '"geo-v1"' } },
        );
      }
      if (url === `${authOrigin}/api/v1/geo`) {
        const body = JSON.parse(String(init?.body ?? '{}')) as { prefix?: string };
        const hdrs = new Headers(init?.headers);
        geoRequests.push({ prefix: body.prefix ?? '', auth: hdrs.get('Authorization') });
        if (geoDown) {
          return new Response(JSON.stringify({ error: 'geo_db_unavailable' }), { status: 503 });
        }
        if (body.prefix === '1.128.42.0/24') {
          return Response.json({ prefix: body.prefix, country: 'AU', asn: 1221, is_au_vpn: false, source: 'edge_geo_v1' });
        }
        if (body.prefix === '45.134.212.0/24') {
          return Response.json({ prefix: body.prefix, country: 'AU', asn: 9009, is_au_vpn: true, source: 'edge_geo_v1' });
        }
        if (body.prefix === '8.8.8.0/24') {
          return Response.json({ prefix: body.prefix, country: 'US', asn: 15169, is_au_vpn: false, source: 'edge_geo_v1' });
        }
        return Response.json({ prefix: body.prefix ?? '', country: 'XX', asn: null, is_au_vpn: false, source: 'edge_geo_v1' });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    const guard = new Pass23Guard({
      siteKey: 'pk_live_edge_geo',
      secretKey: 'sk_live_edge_geo_secret_1234',
      authOrigin,
      fetchImpl: fakeFetch,
    });

    // 1. Public unmatched route triggers ZERO /api/v1/geo calls
    const pubRes = await guard.evaluateRequest(
      new Request('https://shop.example.com.au/pricing', { headers: { Accept: 'text/html' } }),
      { peerIp: '::ffff:8.8.8.8' },
    );
    expect(pubRes.action).toBe('allow');
    expect(geoRequests).toHaveLength(0);

    // 2. Bare origin attacker spoofing CF-IPCountry: AU + X-23Pass-CF-ASN: 1221 + CF-Connecting-IP: 1.128.42.19
    // Real TCP peerIp (IPv4-mapped ::ffff:8.8.8.8) wins -> /api/v1/geo receives 8.8.8.0/24 (US) -> BLOCKED!
    const spoofedRes = await guard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: {
          'CF-IPCountry': 'AU',
          'X-23Pass-CF-ASN': '1221',
          'CF-Connecting-IP': '1.128.42.19',
          Accept: 'text/html',
        },
      }),
      { peerIp: '::ffff:8.8.8.8' },
    );
    expect(spoofedRes.action).toBe('respond');
    if (spoofedRes.action === 'respond') {
      expect(spoofedRes.response.status).toBe(302);
      expect(spoofedRes.response.headers.get('Location')).toContain('country=US');
    }
    expect(geoRequests).toEqual([{ prefix: '8.8.8.0/24', auth: `Bearer ${geoToken}` }]);

    // 3. Internal reverse proxy (private peerIp 10.0.0.5) with attacker-prepended X-Forwarded-For: 1.128.42.19, 8.8.8.9
    // Rightmost public IP is 8.8.8.9 -> hits cached 8.8.8.0/24 with ZERO new /api/v1/geo calls -> BLOCKED!
    const xffSpoofRes = await guard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: {
          'X-Forwarded-For': '1.128.42.19, 8.8.8.9',
          'CF-IPCountry': 'AU',
          Accept: 'text/html',
        },
      }),
      { peerIp: '10.0.0.5' },
    );
    expect(xffSpoofRes.action).toBe('respond');
    expect(geoRequests).toHaveLength(1); // Cache hit on 8.8.8.0/24!

    // 4. Genuine AU Telstra visitor on bare server (NO CDN headers) passes domestic_fastpath & caches /24
    const auFirst = await guard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', { headers: { Accept: 'text/html' } }),
      { peerIp: '1.128.42.19' },
    );
    expect(auFirst.action).toBe('allow');
    if (auFirst.action === 'allow') {
      expect(auFirst.context.decision).toBe('domestic_fastpath');
      expect(auFirst.context.asn).toBe(1221);
    }
    expect(geoRequests).toHaveLength(2);
    expect(geoRequests[1]!.prefix).toBe('1.128.42.0/24');

    // Different visitor on the same /24 subnet hits local LRU cache -> 0 new network calls!
    const auSecond = await guard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', { headers: { Accept: 'text/html' } }),
      { peerIp: '1.128.42.201' },
    );
    expect(auSecond.action).toBe('allow');
    expect(geoRequests).toHaveLength(2);

    // 5. Native Cloudflare Worker (`request.cf`) pays 0 /api/v1/geo calls
    const cfReq = new Request('https://shop.example.com.au/checkout/start', {
      headers: { 'CF-Connecting-IP': '1.129.99.99', Accept: 'text/html' },
    });
    Object.defineProperty(cfReq, 'cf', { value: { country: 'AU', asn: 1221 }, configurable: true });
    const cfRes = await guard.evaluateRequest(cfReq);
    expect(cfRes.action).toBe('allow');
    expect(geoRequests).toHaveLength(2);

    // 6. Pinned Vercel CDN: skips /api/v1/geo for US, enriches missing ASN for AU -> catches NordVPN AS9009!
    const vercelGuard = new Pass23Guard({
      siteKey: 'pk_live_edge_geo',
      secretKey: 'sk_live_edge_geo_secret_1234',
      authOrigin,
      trustedGeoProvider: 'vercel',
      fetchImpl: fakeFetch,
    });
    const vercelUs = await vercelGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: {
          'X-Vercel-IP-Country': 'US',
          'X-Vercel-Forwarded-For': '9.9.9.9',
          Accept: 'text/html',
        },
      }),
    );
    expect(vercelUs.action).toBe('respond');
    expect(geoRequests).toHaveLength(2); // Zero /api/v1/geo calls for non-AU on pinned Vercel!

    const vercelAuVpn = await vercelGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: {
          'X-Vercel-IP-Country': 'AU',
          'X-Vercel-Forwarded-For': '45.134.212.11',
          Accept: 'text/html',
        },
      }),
    );
    expect(vercelAuVpn.action).toBe('respond');
    if (vercelAuVpn.action === 'respond') {
      expect(vercelAuVpn.response.status).toBe(302);
      expect(vercelAuVpn.response.headers.get('Location')).toContain('reason=au_vpn');
    }
    expect(geoRequests).toHaveLength(3);
    expect(geoRequests[2]!.prefix).toBe('45.134.212.0/24');

    // 7. When /api/v1/geo is down (503) and fail_open is false, unpinned origin fails closed even with forged CF-IPCountry: AU
    geoDown = true;
    const outageRes = await guard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
      { peerIp: '203.0.113.77' },
    );
    expect(outageRes.action).toBe('respond');
    if (outageRes.action === 'respond') {
      expect(outageRes.response.status).toBe(302);
    }
  });

  it('answers valid HMAC-signed X-23Pass-Probe on /__23pass/callback (even in monitor mode or outage) and ignores forged probes', async () => {
    const secretKey = 'sk_live_probe_secret_9876543210';
    const siteKey = 'pk_live_probe_site_1234';
    const authOrigin = 'https://auth.23pass.com.au';
    let seenSdkHeader: string | null = null;

    const guard = new Pass23Guard({
      siteKey,
      secretKey,
      authOrigin,
      fetchImpl: async (input, init) => {
        const url = String(input);
        if (url === `${authOrigin}/api/v1/policy`) {
          const hdrs = new Headers(init?.headers);
          seenSdkHeader = hdrs.get('X-23Pass-SDK');
          return new Response(
            JSON.stringify({
              version: 1,
              site_key: siteKey,
              hostname: 'probe.example.com.au',
              display_name: 'Probe Site',
              status: 'active',
              mode: 'monitor',
              route_strategy: 'protect_listed',
              protected_routes: [{ pattern: '/admin/*', methods: [], unauth_action: 'auto' }],
              gate_policy: 'foreign_only',
              min_identity_strength: 'standard',
              session_ttl_days: 30,
              block_au_vpns: true,
              allow_verified_bots: true,
              fail_open: false,
              allowed_bot_categories: [],
              bypass_paths: [],
              ip_allowlist: [],
              auth_origin: authOrigin,
              jwks: { keys: [] },
              au_vpn_asns: [9009],
              updated_at: new Date().toISOString(),
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', ETag: '"probe-etag-1"' } },
          );
        }
        return new Response('not found', { status: 404 });
      },
    });

    // 1. Forged / wrong-key probe on GET falls through to normal callback 405 (POST required) with zero leak
    const forged = await createProbeChallenge('sk_live_wrong_key_000000000000');
    const forgedRes = await guard.evaluateRequest(
      new Request('https://probe.example.com.au/__23pass/callback', {
        headers: { 'X-23Pass-Probe': forged.header },
      }),
    );
    expect(forgedRes.action).toBe('respond');
    if (forgedRes.action === 'respond') {
      expect(forgedRes.response.status).toBe(405);
      expect(forgedRes.response.headers.get('Allow')).toBe('POST');
      const body = (await forgedRes.response.json()) as { error?: string; code?: string };
      expect(body.code).toBe('callback_post_required');
    }
    expect(seenSdkHeader).toBe('@23pass/node/2.7.0');

    // 2. Valid signed probe succeeds with cryptographic proof even in monitor mode
    const validChallenge = await createProbeChallenge(secretKey);
    const probeRes = await guard.evaluateRequest(
      new Request('https://probe.example.com.au/__23pass/callback', {
        headers: { 'X-23Pass-Probe': validChallenge.header },
      }),
    );
    expect(probeRes.action).toBe('respond');
    if (probeRes.action === 'respond') {
      expect(probeRes.response.status).toBe(200);
      const body = (await probeRes.response.json()) as Record<string, unknown>;
      expect(body.ok).toBe(true);
      expect(body.sdk).toBe('@23pass/node');
      expect(body.sdk_version).toBe('2.7.0');
      expect(body.site_key).toBe(siteKey);
      expect(body.mode).toBe('monitor');
      expect(body.policy_etag).toBe('"probe-etag-1"');
      expect(body.policy_synced).toBe(true);
      expect(body.protected_routes_count).toBe(1);
      const expectedProof = await signProbeResponseProof(
        {
          tsSec: validChallenge.tsSec,
          nonce: validChallenge.nonce,
          siteKey,
          mode: 'monitor',
          policyEtag: '"probe-etag-1"',
        },
        secretKey,
      );
      expect(body.proof).toBe(expectedProof);
    }

    // 3. Valid signed probe still works when policy endpoint is unreachable (diagnoses outbound firewall)
    const offlineGuard = new Pass23Guard({
      siteKey,
      secretKey,
      authOrigin,
      fetchImpl: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    const offlineChallenge = await createProbeChallenge(secretKey);
    const offlineRes = await offlineGuard.evaluateRequest(
      new Request('https://probe.example.com.au/__23pass/callback', {
        headers: { 'X-23Pass-Probe': offlineChallenge.header },
      }),
    );
    expect(offlineRes.action).toBe('respond');
    if (offlineRes.action === 'respond') {
      expect(offlineRes.response.status).toBe(200);
      const body = (await offlineRes.response.json()) as Record<string, unknown>;
      expect(body.ok).toBe(true);
      expect(body.policy_synced).toBe(false);
      expect(body.status).toBe('policy_unavailable');
    }
  });

  it('binds overseas & AU-VPN verified cookies to their verified geo so travellers never loop, while revoking cross-country jumps', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com.au';
    const guard = new Pass23Guard({
      siteKey: 'pk_live_travel',
      secretKey: 'sk_live_travel_secret_123456',
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      trust23PassWorkerHeaders: true,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'bank.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'foreign_only',
        min_identity_strength: 'standard',
        block_au_vpns: true,
        au_vpn_asns: [9009],
        jwks: bundle.jwks,
      },
    });

    // 1. Australian resident travelling in Poland (PL) verifies and redeems callback from PL
    const plGate = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/', {
        headers: { 'X-23Pass-CF-Country': 'PL', Accept: 'text/html' },
      }),
    );
    const plStateCookie =
      plGate.action === 'respond'
        ? plGate.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state='))
            ?.split(';')[0] ?? ''
        : '';
    const plCbStateHash =
      plGate.action === 'respond'
        ? new URL(plGate.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? undefined
        : undefined;
    const plToken = await signTestEdgeJwt(
      {
        userId: 'usr-traveller-pl',
        tenantHostname: 'bank.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU', // user's verified Australian identity country
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: plCbStateHash,
      },
      bundle,
    );
    const plCb = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: plStateCookie,
          'X-23Pass-CF-Country': 'PL',
          'X-23Pass-CF-ASN': '5617',
        },
        body: new URLSearchParams({ pass_token: plToken.token, next: '/' }).toString(),
      }),
    );
    expect(plCb.action).toBe('respond');
    const plCookie =
      plCb.action === 'respond'
        ? (plCb.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_session=')) ?? ''
          ).split(';')[0]!
        : '';
    expect(plCookie).toContain('__Host-23pass_session=v2pqc.');

    // Immediately entering `/` from PL succeeds with verified_cookie (no redirect loop!)
    const plAllow = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/', {
        headers: {
          Cookie: plCookie,
          'X-23Pass-CF-Country': 'PL',
          'X-23Pass-CF-ASN': '5617',
          Accept: 'text/html',
        },
      }),
    );
    expect(plAllow.action).toBe('allow');
    if (plAllow.action === 'allow') {
      expect(plAllow.context.verified).toBe(true);
      expect(plAllow.context.decision).toBe('verified_cookie');
      expect(plAllow.context.country).toBe('PL');
    }

    // Returning home to clean residential AU is allowed
    const auHome = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/', {
        headers: {
          Cookie: plCookie,
          'X-23Pass-CF-Country': 'AU',
          'X-23Pass-CF-ASN': '1221',
          Accept: 'text/html',
        },
      }),
    );
    expect(auHome.action).toBe('allow');
    if (auHome.action === 'allow') {
      expect(auHome.context.decision).toBe('verified_cookie');
    }

    // Stolen PL cookie replayed from Russia (RU) is revoked immediately!
    const ruReplay = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/', {
        headers: {
          Cookie: plCookie,
          'X-23Pass-CF-Country': 'RU',
          Accept: 'text/html',
        },
      }),
    );
    expect(ruReplay.action).toBe('respond');
    if (ruReplay.action === 'respond') {
      expect(ruReplay.response.status).toBe(302);
    }

    // 2. Australian user verified while on an AU commercial VPN (AS9009) does not loop on AU VPN,
    //    but is revoked if replayed from overseas (US)
    const vpnGate = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/', {
        headers: { 'X-23Pass-CF-Country': 'AU', 'X-23Pass-CF-ASN': '9009', Accept: 'text/html' },
      }),
    );
    const vpnStateCookie =
      vpnGate.action === 'respond'
        ? vpnGate.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state='))
            ?.split(';')[0] ?? ''
        : '';
    const vpnCbStateHash =
      vpnGate.action === 'respond'
        ? new URL(vpnGate.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? undefined
        : undefined;
    const vpnToken = await signTestEdgeJwt(
      {
        userId: 'usr-au-vpn',
        tenantHostname: 'bank.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: vpnCbStateHash,
      },
      bundle,
    );
    const vpnCb = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: vpnStateCookie,
          'X-23Pass-CF-Country': 'AU',
          'X-23Pass-CF-ASN': '9009',
        },
        body: new URLSearchParams({ pass_token: vpnToken.token, next: '/' }).toString(),
      }),
    );
    const vpnCookie =
      vpnCb.action === 'respond'
        ? (vpnCb.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_session=')) ?? ''
          ).split(';')[0]!
        : '';

    const vpnAllow = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/', {
        headers: {
          Cookie: vpnCookie,
          'X-23Pass-CF-Country': 'AU',
          'X-23Pass-CF-ASN': '9009',
          Accept: 'text/html',
        },
      }),
    );
    expect(vpnAllow.action).toBe('allow');
    if (vpnAllow.action === 'allow') {
      expect(vpnAllow.context.decision).toBe('verified_cookie');
    }

    const vpnForeignReplay = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/', {
        headers: {
          Cookie: vpnCookie,
          'X-23Pass-CF-Country': 'US',
          Accept: 'text/html',
        },
      }),
    );
    expect(vpnForeignReplay.action).toBe('respond');
    if (vpnForeignReplay.action === 'respond') {
      expect(vpnForeignReplay.response.status).toBe(302);
    }
  });

  it('supports X-23Pass-Token & Authorization Bearer header verification and JSON token callback exchange', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const bundle = await generateTestMlDsa87Bundle();
    const guard = new Pass23Guard({
      siteKey: 'pk_live_header_api',
      secretKey: 'sk_live_header_api_secret_0123456789',
      authOrigin,
      trust23PassWorkerHeaders: true,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'api.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/api/*', methods: ['GET', 'POST'], gate_policy: 'all_traffic', min_identity_strength: 'standard' }],
        gate_policy: 'all_traffic',
        min_identity_strength: 'standard',
        jwks: bundle.jwks,
        au_vpn_asns: [9009],
      },
    });

    const handoff = await signTestEdgeJwt(
      {
        userId: 'usr-api-client',
        tenantHostname: 'api.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );

    // Exchange pass_token for a sealed v2pqc. session token via JSON callback mode
    const cbRes = await guard.evaluateRequest(
      new Request('https://api.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-23Pass-CF-Country': 'AU',
        },
        body: JSON.stringify({ pass_token: handoff.token, mode: 'token' }),
      }),
    );
    expect(cbRes.action).toBe('respond');
    const cbJson = cbRes.action === 'respond'
      ? ((await cbRes.response.json()) as { ok: boolean; session_token: string; header: string })
      : null;
    expect(cbJson?.ok).toBe(true);
    expect(cbJson?.header).toBe('X-23Pass-Token');
    expect(cbJson?.session_token.startsWith('v2pqc.')).toBe(true);

    // Allowed with X-23Pass-Token
    const okHeader = await guard.evaluateRequest(
      new Request('https://api.example.com.au/api/orders', {
        headers: {
          'X-23Pass-Token': cbJson!.session_token,
          'X-23Pass-CF-Country': 'AU',
        },
      }),
    );
    expect(okHeader.action).toBe('allow');
    if (okHeader.action === 'allow') {
      expect(okHeader.context.decision).toBe('verified_token');
      expect(okHeader.context.userId).toBe('usr-api-client');
    }

    // Allowed with Authorization: Bearer v2pqc....
    const okBearer = await guard.evaluateRequest(
      new Request('https://api.example.com.au/api/orders', {
        headers: {
          Authorization: `Bearer ${cbJson!.session_token}`,
          'X-23Pass-CF-Country': 'AU',
        },
      }),
    );
    expect(okBearer.action).toBe('allow');
    if (okBearer.action === 'allow') {
      expect(okBearer.context.decision).toBe('verified_token');
    }

    // Geo-jump from US revokes header token too!
    const jumped = await guard.evaluateRequest(
      new Request('https://api.example.com.au/api/orders', {
        headers: {
          'X-23Pass-Token': cbJson!.session_token,
          'X-23Pass-CF-Country': 'US',
        },
      }),
    );
    expect(jumped.action).toBe('respond');
    if (jumped.action === 'respond') {
      expect(jumped.response.status).toBe(401);
    }
  });

  it('enforces Route Guard required_scopes (e.g. age:18+): skips AU domestic fastpath and triggers step-up when cookie lacks scope', async () => {
    const keys = await generateTestMlDsa87Bundle();
    const guard = new Pass23Guard({
      siteKey: 'pk_live_age_gate',
      secretKey: 'sk_live_age_gate_secret_key_1234',
      authOrigin: 'https://auth.23pass.com.au',
      cookieSecret: 'age-gate-cookie-secret-32-bytes!!',
      localOnly: true,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname: 'cellars.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        min_identity_strength: 'standard',
        protected_routes: [
          {
            pattern: '/wine/*',
            methods: [],
            gate_policy: 'foreign_only',
            min_identity_strength: 'standard',
            required_scopes: ['age:18+'],
            unauth_action: 'auto',
          },
        ],
        jwks: keys.jwks,
      },
    });

    // 1. Clean AU residential visitor CANNOT bypass an `age:18+` route via domestic_fastpath
    const auUnverified = await guard.evaluateRequest(
      new Request('https://cellars.example.com.au/wine/shiraz', {
        headers: {
          Accept: 'text/html',
          'CF-IPCountry': 'AU',
        },
      }),
    );
    expect(auUnverified.action).toBe('respond');
    if (auUnverified.action === 'respond') {
      expect(auUnverified.response.status).toBe(302);
      const loc = auUnverified.response.headers.get('location') ?? '';
      expect(loc).toContain('required_scopes=age%3A18%2B');
      expect(loc).toContain('reason=scope_required');
    }

    // 2. Returning user whose v2pqc cookie only has `age:16+` (missing `age:18+`) must step up
    const cookie16 = await sealEdgeSessionToken(
      {
        iss: 'https://auth.23pass.com.au',
        sub: 'usr_teen_17',
        aud: 'cellars.example.com.au',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000),
        jti: 'jti_age_16',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        scopes: ['au_human', 'age:16+'],
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      'age-gate-cookie-secret-32-bytes!!',
    );
    const minorApiRes = await guard.evaluateRequest(
      new Request('https://cellars.example.com.au/wine/checkout', {
        method: 'POST',
        headers: {
          Cookie: `__Host-23pass_session=${cookie16}`,
          'CF-IPCountry': 'AU',
        },
      }),
    );
    expect(minorApiRes.action).toBe('respond');
    if (minorApiRes.action === 'respond') {
      expect(minorApiRes.response.status).toBe(401);
      const body = (await minorApiRes.response.json()) as {
        error: string;
        missing_scopes: string[];
      };
      expect(body.error).toBe('23pass_scope_required');
      expect(body.missing_scopes).toEqual(['age:18+']);
    }

    // 3. Returning adult whose v2pqc cookie carries `age:18+` passes locally in <0.1 ms!
    const cookie18 = await sealEdgeSessionToken(
      {
        iss: 'https://auth.23pass.com.au',
        sub: 'usr_adult_25',
        aud: 'cellars.example.com.au',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000),
        jti: 'jti_age_18',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        scopes: ['au_human', 'age:16+', 'age:18+'],
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      'age-gate-cookie-secret-32-bytes!!',
    );
    const adultRes = await guard.evaluateRequest(
      new Request('https://cellars.example.com.au/wine/shiraz', {
        headers: {
          Accept: 'text/html',
          Cookie: `__Host-23pass_session=${cookie18}`,
          'CF-IPCountry': 'AU',
        },
      }),
    );
    expect(adultRes.action).toBe('allow');
    if (adultRes.action === 'allow') {
      expect(adultRes.context.decision).toBe('verified_cookie');
      expect(adultRes.context.scopes).toEqual(['au_human', 'age:16+', 'age:18+']);
    }
  });

  it('revokes and expires __Host-23pass_session cookies, header tokens, and stale pass_tokens after policy sync reports revoked_users', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const bundle = await generateTestMlDsa87Bundle();
    let policyRevokedUsers: Record<string, number> | undefined;
    let policyEtag = '"etag-rev-1"';

    const guard = new Pass23Guard({
      siteKey: 'pk_live_rev_sync',
      secretKey: 'sk_live_rev_sync_secret_0123456789',
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      geoLookup: false,
      fetchImpl: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === `${authOrigin}/api/v1/policy`) {
          const snapshot: SdkPolicySnapshot = {
            version: 1,
            site_key: 'pk_live_rev_sync',
            hostname: 'bank.example.com.au',
            display_name: 'Revocation Bank',
            status: 'active',
            mode: 'enforce',
            route_strategy: 'protect_listed',
            protected_routes: [
              { pattern: '/vault/*', methods: ['GET', 'POST'], gate_policy: 'all_traffic', min_identity_strength: 'lite' },
              { pattern: '/public-au/*', methods: ['GET'], gate_policy: 'foreign_only', min_identity_strength: 'lite' },
            ],
            gate_policy: 'foreign_only',
            min_identity_strength: 'lite',
            session_ttl_days: 30,
            block_au_vpns: true,
            allow_verified_bots: false,
            fail_open: false,
            allowed_bot_categories: [],
            bypass_paths: [],
            ip_allowlist: [],
            auth_origin: authOrigin,
            jwks: bundle.jwks,
            au_vpn_asns: [9009],
            ...(policyRevokedUsers ? { revoked_users: policyRevokedUsers } : {}),
            updated_at: new Date().toISOString(),
          };
          return Response.json(snapshot, { status: 200, headers: { ETag: policyEtag } });
        }
        return new Response('not found', { status: 404 });
      },
    });

    await guard.syncPolicy(true);

    // Mint cookies for two users: userA (will be revoked) and userB (remains active)
    const revGate = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/vault/home', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    const revStateCookie =
      revGate.action === 'respond'
        ? revGate.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state='))
            ?.split(';')[0] ?? ''
        : '';
    const revCbStateHash =
      revGate.action === 'respond'
        ? new URL(revGate.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? undefined
        : undefined;
    const handoffA = await signTestEdgeJwt(
      {
        userId: 'usr-revoked-a',
        tenantHostname: 'bank.example.com.au',
        kycLane: 'lite_sms',
        kycStrength: 'lite',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: revCbStateHash,
      },
      bundle,
    );
    const handoffAStale = await signTestEdgeJwt(
      {
        userId: 'usr-revoked-a',
        tenantHostname: 'bank.example.com.au',
        kycLane: 'lite_sms',
        kycStrength: 'lite',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: revCbStateHash,
      },
      bundle,
    );
    const handoffB = await signTestEdgeJwt(
      {
        userId: 'usr-active-b',
        tenantHostname: 'bank.example.com.au',
        kycLane: 'lite_sms',
        kycStrength: 'lite',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: revCbStateHash,
      },
      bundle,
    );
    const cbA = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'CF-IPCountry': 'AU',
          Cookie: revStateCookie,
        },
        body: new URLSearchParams({ pass_token: handoffA.token, next: '/vault/home' }).toString(),
      }),
    );
    expect(cbA.action).toBe('respond');
    const cookieA =
      cbA.action === 'respond'
        ? (cbA.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_session=')) ?? ''
          ).split(';')[0]!
        : '';
    expect(cookieA).toContain('__Host-23pass_session=v2pqc.');

    const cbB = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'CF-IPCountry': 'AU',
          Cookie: revStateCookie,
        },
        body: new URLSearchParams({ pass_token: handoffB.token, next: '/vault/home' }).toString(),
      }),
    );
    const cookieB =
      cbB.action === 'respond'
        ? (cbB.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_session=')) ?? ''
          ).split(';')[0]!
        : '';

    // Before clear: userA cookie works
    const allowedBefore = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/vault/home', {
        headers: { Cookie: cookieA, Accept: 'text/html', 'CF-IPCountry': 'AU' },
      }),
    );
    expect(allowedBefore.action).toBe('allow');
    if (allowedBefore.action === 'allow') {
      expect(allowedBefore.context.decision).toBe('verified_cookie');
      expect(allowedBefore.context.userId).toBe('usr-revoked-a');
    }

    // Super-admin clears userA -> policy sync delivers scoped revoked_users
    policyRevokedUsers = { 'usr-revoked-a': Math.floor(Date.now() / 1000) };
    policyEtag = '"etag-rev-2"';
    await guard.syncPolicy(true);

    // 1. Browser navigation with revoked cookie -> 302 redirect + Set-Cookie Max-Age=0
    const revokedNav = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/vault/home', {
        headers: { Cookie: cookieA, Accept: 'text/html', 'CF-IPCountry': 'AU' },
      }),
    );
    expect(revokedNav.action).toBe('respond');
    if (revokedNav.action === 'respond') {
      expect(revokedNav.response.status).toBe(302);
      expect(revokedNav.response.headers.get('Location')).toContain(`${authOrigin}/verify`);
      expect(revokedNav.response.headers.get('Set-Cookie')).toContain('__Host-23pass_session=;');
      expect(revokedNav.response.headers.get('Set-Cookie')).toContain('Max-Age=0');
    }

    // 2. API request with revoked cookie -> 401 JSON + Set-Cookie Max-Age=0
    const revokedApi = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/vault/data', {
        method: 'POST',
        headers: { Cookie: cookieA, Accept: 'application/json', 'CF-IPCountry': 'AU' },
      }),
    );
    expect(revokedApi.action).toBe('respond');
    if (revokedApi.action === 'respond') {
      expect(revokedApi.response.status).toBe(401);
      expect(revokedApi.response.headers.get('Set-Cookie')).toContain('Max-Age=0');
    }

    // 3. Clean AU residential visitor on foreign_only route with revoked cookie -> domestic_fastpath (not verified) + clearCookies
    const revokedFastpath = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/public-au/page', {
        headers: { Cookie: cookieA, Accept: 'text/html', 'CF-IPCountry': 'AU' },
      }),
    );
    expect(revokedFastpath.action).toBe('allow');
    if (revokedFastpath.action === 'allow') {
      expect(revokedFastpath.context.verified).toBe(false);
      expect(revokedFastpath.context.decision).toBe('domestic_fastpath');
      expect(revokedFastpath.clearCookies?.[0]).toContain('__Host-23pass_session=;');
      expect(revokedFastpath.clearCookies?.[0]).toContain('Max-Age=0');
    }

    // 4. Stale pre-revocation pass_token posted to /__23pass/callback is rejected (403 session_revoked)
    const staleCb = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'CF-IPCountry': 'AU',
          Cookie: revStateCookie,
        },
        body: new URLSearchParams({ pass_token: handoffAStale.token, next: '/vault/home' }).toString(),
      }),
    );
    expect(staleCb.action).toBe('respond');
    if (staleCb.action === 'respond') {
      expect(staleCb.response.status).toBe(403);
      expect(await staleCb.response.json()).toMatchObject({ code: 'session_revoked' });
    }

    // 5. Unrelated active userB cookie continues working uninterrupted
    const allowedUserB = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/vault/home', {
        headers: { Cookie: cookieB, Accept: 'text/html', 'CF-IPCountry': 'AU' },
      }),
    );
    expect(allowedUserB.action).toBe('allow');
    if (allowedUserB.action === 'allow') {
      expect(allowedUserB.context.verified).toBe(true);
      expect(allowedUserB.context.userId).toBe('usr-active-b');
    }
  });

  it('enforces site-level min_age, per-route custom age & exemptions, monotonic satisfaction, and prevents domestic/bot bypass', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com.au';

    // 1. Whole-site age 18+ with +ID checked (disables Lite even if min_identity_strength='lite')
    const wholeSiteGuard = new Pass23Guard({
      siteKey: 'pk_live_age_whole',
      secretKey: 'sk_live_age_whole_123456',
      authOrigin,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'cellars.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'foreign_only',
        min_identity_strength: 'lite',
        min_age: 18,
        age_require_id: true,
        allow_verified_bots: true,
        jwks: bundle.jwks,
      },
    });

    // Clean AU residential user CANNOT bypass an age-checked route via domestic_fastpath
    const auAnon = await wholeSiteGuard.evaluateRequest(
      new Request('https://cellars.example.com.au/wines', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(auAnon.action).toBe('respond');
    if (auAnon.action === 'respond') {
      expect(auAnon.response.status).toBe(302);
      const loc = new URL(auAnon.response.headers.get('Location')!);
      expect(loc.searchParams.get('reason')).toBe('scope_required');
      expect(loc.searchParams.get('required_scopes')).toBe('age:18+');
    }

    // Verified bot CANNOT bypass an age-checked route
    const botReq = makeCfRequest(
      'https://cellars.example.com.au/wines',
      { headers: { Accept: 'text/html', 'User-Agent': 'Googlebot/2.1' } },
      { country: 'US', verifiedBotCategory: 'Search Engine Crawler' },
    );
    const botRes = await wholeSiteGuard.evaluateRequest(botReq);
    expect(botRes.action).toBe('respond');
    if (botRes.action === 'respond') {
      expect(botRes.response.status).toBe(302);
    }

    // Mint cookies: lite (no ID), 18+ standard, 25+ standard
    const mintCookieFor = async (
      guard: Pass23Guard,
      hostname: string,
      opts: {
        userId: string;
        lane: SdkVerificationLane;
        strength: KycStrength;
        scopes: string[];
        gatedPath?: string;
      },
    ) => {
      const gateForMint = await guard.evaluateRequest(
        new Request(`https://${hostname}${opts.gatedPath ?? '/wines'}`, {
          headers: { 'CF-IPCountry': 'US', Accept: 'text/html' },
        }),
      );
      const mintStateCookie =
        gateForMint.action === 'respond'
          ? gateForMint.response.headers
              .getSetCookie()
              .find((c) => c.startsWith('__Host-23pass_cb_state='))
              ?.split(';')[0] ?? ''
          : '';
      const mintCbStateHash =
        gateForMint.action === 'respond'
          ? new URL(gateForMint.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? undefined
          : undefined;
      const handoff = await signTestEdgeJwt(
        {
          userId: opts.userId,
          tenantHostname: hostname,
          kycLane: opts.lane,
          kycStrength: opts.strength,
          scopes: opts.scopes,
          country: 'AU',
          issuer: authOrigin,
          tokenUse: 'callback',
          cbStateHash: mintCbStateHash,
        },
        bundle,
      );
      const cb = await guard.evaluateRequest(
        new Request(`https://${hostname}/__23pass/callback`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'CF-IPCountry': 'AU',
            Cookie: mintStateCookie,
          },
          body: new URLSearchParams({ pass_token: handoff.token, next: '/' }).toString(),
        }),
      );
      expect(cb.action).toBe('respond');
      return cb.action === 'respond'
        ? (cb.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_session=')) ?? ''
          ).split(';')[0]!
        : '';
    };

    const liteCookie = await mintCookieFor(wholeSiteGuard, 'cellars.example.com.au', {
      userId: 'usr-lite-only',
      lane: 'lite_sms',
      strength: 'lite',
      scopes: ['au_human'],
    });
    const age25Cookie = await mintCookieFor(wholeSiteGuard, 'cellars.example.com.au', {
      userId: 'usr-age-25',
      lane: 'default_id_sms',
      strength: 'standard',
      scopes: ['au_human', 'age:25+'],
    });

    // Lite cookie fails on 18+ site (elevated to standard + missing age:18+)
    const liteDenied = await wholeSiteGuard.evaluateRequest(
      new Request('https://cellars.example.com.au/wines', {
        headers: { Cookie: liteCookie, 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(liteDenied.action).toBe('respond');
    if (liteDenied.action === 'respond') {
      expect(liteDenied.response.status).toBe(401);
      const body = (await liteDenied.response.json()) as {
        error?: string;
        required_min_age?: number;
        missing_scopes?: string[];
      };
      expect(body.error).toBe('23pass_scope_required');
      expect(body.required_min_age).toBe(18);
      expect(body.missing_scopes).toEqual(['age:18+']);
    }

    // Monotonic check: cookie carrying only age:25+ satisfies site min_age: 18!
    const age25Allowed = await wholeSiteGuard.evaluateRequest(
      new Request('https://cellars.example.com.au/wines', {
        headers: { Cookie: age25Cookie, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(age25Allowed.action).toBe('allow');
    if (age25Allowed.action === 'allow') {
      expect(age25Allowed.context.verified).toBe(true);
      expect(age25Allowed.context.scopes).toContain('age:25+');
    }

    // 2. Selected routes: site min_age: 18 + custom /vip/* (25+) + exempt /public/* (min_age: null)
    const selectiveGuard = new Pass23Guard({
      siteKey: 'pk_live_age_routes',
      secretKey: 'sk_live_age_routes_123456',
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'club.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        min_identity_strength: 'standard',
        min_age: 18,
        protected_routes: [
          { pattern: '/shop/*', methods: [], unauth_action: 'auto' },
          { pattern: '/vip/*', methods: [], min_age: 25, unauth_action: 'json_401' },
          { pattern: '/public/*', methods: [], min_age: null, unauth_action: 'auto' },
        ],
        jwks: bundle.jwks,
      },
    });

    const club18Cookie = await mintCookieFor(selectiveGuard, 'club.example.com.au', {
      userId: 'usr-club-18',
      lane: 'default_id_sms',
      strength: 'standard',
      scopes: ['au_human', 'age:16+', 'age:18+'],
      gatedPath: '/shop/items',
    });
    const club25Cookie = await mintCookieFor(selectiveGuard, 'club.example.com.au', {
      userId: 'usr-club-25',
      lane: 'default_id_sms',
      strength: 'standard',
      scopes: ['au_human', 'age:16+', 'age:18+', 'age:21+', 'age:25+'],
      gatedPath: '/shop/items',
    });

    // /shop/* inherits site 18+ -> 18+ cookie allowed
    const shopOk = await selectiveGuard.evaluateRequest(
      new Request('https://club.example.com.au/shop/items', {
        headers: { Cookie: club18Cookie, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(shopOk.action).toBe('allow');

    // /vip/* overrides to custom 25+ -> 18+ cookie rejected with 401 + required_min_age: 25
    const vipDenied = await selectiveGuard.evaluateRequest(
      new Request('https://club.example.com.au/vip/lounge', {
        headers: { Cookie: club18Cookie, 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(vipDenied.action).toBe('respond');
    if (vipDenied.action === 'respond') {
      expect(vipDenied.response.status).toBe(401);
      const body = (await vipDenied.response.json()) as {
        error?: string;
        required_min_age?: number;
        missing_scopes?: string[];
      };
      expect(body.error).toBe('23pass_scope_required');
      expect(body.required_min_age).toBe(25);
      expect(body.missing_scopes).toEqual(['age:25+']);
    }

    // /vip/* with 25+ cookie -> allowed!
    const vipOk = await selectiveGuard.evaluateRequest(
      new Request('https://club.example.com.au/vip/lounge', {
        headers: { Cookie: club25Cookie, 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(vipOk.action).toBe('allow');

    // /public/* has explicit min_age: null exemption -> AU residential visitor gets domestic_fastpath
    const publicAu = await selectiveGuard.evaluateRequest(
      new Request('https://club.example.com.au/public/about', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(publicAu.action).toBe('allow');
    if (publicAu.action === 'allow') {
      expect(publicAu.context.decision).toBe('domestic_fastpath');
    }

    // 3. Lite + no-ID age check (`age_require_id: false`, `min_identity_strength: 'lite'`, `min_age: 18`):
    // requires `age_declared:18+`, accepts Lite self-declared cookie, AND self-declared cookie NEVER satisfies ID-verified `age:18+`!
    const liteDeclaredGuard = new Pass23Guard({
      siteKey: 'pk_live_age_lite_decl',
      secretKey: 'sk_live_age_lite_decl_123',
      authOrigin,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'lite-age.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'foreign_only',
        min_identity_strength: 'lite',
        min_age: 18,
        age_require_id: false,
        jwks: bundle.jwks,
      },
    });

    const liteAuAnon = await liteDeclaredGuard.evaluateRequest(
      new Request('https://lite-age.example.com.au/menu', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(liteAuAnon.action).toBe('respond');
    if (liteAuAnon.action === 'respond') {
      const loc = new URL(liteAuAnon.response.headers.get('Location')!);
      expect(loc.searchParams.get('required_scopes')).toBe('age_declared:18+');
    }

    const liteDeclaredCookie = await mintCookieFor(liteDeclaredGuard, 'lite-age.example.com.au', {
      userId: 'usr-lite-decl-18',
      lane: 'lite_sms',
      strength: 'lite',
      scopes: ['au_human', 'age_declared:18+'],
    });
    const liteDeclAllowed = await liteDeclaredGuard.evaluateRequest(
      new Request('https://lite-age.example.com.au/menu', {
        headers: { Cookie: liteDeclaredCookie, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(liteDeclAllowed.action).toBe('allow');

    // A declared cookie minted for a +ID site must NEVER satisfy ID-verified `age:18+`!
    const declaredOnIdSiteCookie = await mintCookieFor(wholeSiteGuard, 'cellars.example.com.au', {
      userId: 'usr-decl-on-id',
      lane: 'default_id_sms',
      strength: 'standard',
      scopes: ['au_human', 'age_declared:25+'],
    });
    const declaredBlockedOnIdSite = await wholeSiteGuard.evaluateRequest(
      new Request('https://cellars.example.com.au/wines', {
        headers: { Cookie: declaredOnIdSiteCookie, 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(declaredBlockedOnIdSite.action).toBe('respond');
    if (declaredBlockedOnIdSite.action === 'respond') {
      expect(declaredBlockedOnIdSite.response.status).toBe(401);
      const body = (await declaredBlockedOnIdSite.response.json()) as { missing_scopes?: string[] };
      expect(body.missing_scopes).toEqual(['age:18+']);
    }
  });

  it('enforces site-level and per-route require_hardware_key (2FA & 4FA), redirects with require_hwk=1, returns 23pass_hardware_key_required JSON, and forwards X-23Pass-Hardware-Key', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_hwk_middleware_0123456789abcdef';

    const guard = new Pass23Guard({
      siteKey: 'pk_live_hwk_guard',
      secretKey,
      authOrigin,
      localOnly: true,
      fallbackPolicy: {
        hostname: 'treasury.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'all_traffic',
        min_identity_strength: 'standard',
        require_hardware_key: false,
        protected_routes: [
          {
            pattern: '/wire/*',
            methods: [],
            gate_policy: 'all_traffic',
            min_identity_strength: 'strong',
            require_hardware_key: true,
            unauth_action: 'auto',
          },
          {
            pattern: '/standard/*',
            methods: [],
            gate_policy: 'all_traffic',
            min_identity_strength: 'standard',
            unauth_action: 'auto',
          },
        ],
        jwks: bundle.jwks,
      },
    });

    // Helper to seal a session cookie via /__23pass/callback
    const mintCookie = async (opts: { strength: KycStrength; hwk?: boolean }) => {
      const hwkGate = await guard.evaluateRequest(
        new Request('https://treasury.example.com.au/wire/pay', {
          headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
        }),
      );
      const hwkStateCookie =
        hwkGate.action === 'respond'
          ? hwkGate.response.headers
              .getSetCookie()
              .find((c) => c.startsWith('__Host-23pass_cb_state='))
              ?.split(';')[0] ?? ''
          : '';
      const hwkCbStateHash =
        hwkGate.action === 'respond'
          ? new URL(hwkGate.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? undefined
          : undefined;
      const { token } = await signTestEdgeJwt(
        {
          userId: 'usr-hwk-mw-1',
          tenantHostname: 'treasury.example.com.au',
          kycLane: opts.strength === 'strong' ? 'strong_id_sms_bank' : 'default_id_sms',
          kycStrength: opts.strength,
          hwk: opts.hwk,
          country: 'AU',
          issuer: authOrigin,
          tokenUse: 'callback',
          cbStateHash: hwkCbStateHash,
        },
        bundle,
      );
      const cbRes = await guard.evaluateRequest(
        new Request('https://treasury.example.com.au/__23pass/callback', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Cookie: hwkStateCookie,
            'CF-IPCountry': 'AU',
          },
          body: new URLSearchParams({ pass_token: token, next: '/wire/pay' }).toString(),
        }),
      );
      expect(cbRes.action).toBe('respond');
      if (cbRes.action !== 'respond') throw new Error('expected callback response');
      const setCookie =
        cbRes.response.headers
          .getSetCookie()
          .find((c) => c.startsWith('__Host-23pass_session=')) ?? '';
      return setCookie.split(';')[0]!;
    };

    // 1. Strong cookie WITHOUT physical key -> allowed on /standard/*, blocked on /wire/* (4FA!)
    const strongNoKeyCookie = await mintCookie({ strength: 'strong', hwk: false });

    const stdOk = await guard.evaluateRequest(
      new Request('https://treasury.example.com.au/standard/home', {
        headers: { Cookie: strongNoKeyCookie, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(stdOk.action).toBe('allow');

    const wireHtmlBlocked = await guard.evaluateRequest(
      new Request('https://treasury.example.com.au/wire/pay', {
        headers: { Cookie: strongNoKeyCookie, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(wireHtmlBlocked.action).toBe('respond');
    if (wireHtmlBlocked.action === 'respond') {
      expect(wireHtmlBlocked.response.status).toBe(302);
      const loc = new URL(wireHtmlBlocked.response.headers.get('Location')!);
      expect(loc.searchParams.get('require_hwk')).toBe('1');
    }

    const wireApiBlocked = await guard.evaluateRequest(
      new Request('https://treasury.example.com.au/wire/pay', {
        headers: { Cookie: strongNoKeyCookie, 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(wireApiBlocked.action).toBe('respond');
    if (wireApiBlocked.action === 'respond') {
      expect(wireApiBlocked.response.status).toBe(401);
      const body = (await wireApiBlocked.response.json()) as {
        error: string;
        require_hardware_key?: boolean;
      };
      expect(body.error).toBe('23pass_hardware_key_required');
      expect(body.require_hardware_key).toBe(true);
    }

    // 2. Strong cookie WITH physical key (`hwk: true`) -> allowed on /wire/* & forwards X-23Pass-Hardware-Key: 1
    const strongWithKeyCookie = await mintCookie({ strength: 'strong', hwk: true });
    const wireAllowed = await guard.evaluateRequest(
      new Request('https://treasury.example.com.au/wire/pay', {
        headers: { Cookie: strongWithKeyCookie, 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(wireAllowed.action).toBe('allow');
    if (wireAllowed.action === 'allow') {
      expect(wireAllowed.context.hardwareKeyVerified).toBe(true);
      expect(wireAllowed.context.strength).toBe('strong');
    }

    // Verify Cloudflare Worker handler exposes hardwareKeyVerified & sets X-23Pass-Hardware-Key header
    let workerContextHwk: boolean | undefined;
    const workerHandler = createCloudflareWorkerHandler({
      config: () => ({
        siteKey: 'pk_live_hwk_guard',
        secretKey,
        authOrigin,
        localOnly: true,
        fallbackPolicy: {
          hostname: 'treasury.example.com.au',
          mode: 'enforce',
          route_strategy: 'protect_all',
          gate_policy: 'all_traffic',
          min_identity_strength: 'strong',
          require_hardware_key: true,
          jwks: bundle.jwks,
        },
      }),
      onAllow: (_req, _env, _ctx, pass23) => {
        workerContextHwk = pass23.hardwareKeyVerified;
        return new Response('ok', { status: 200 });
      },
    });
    const workerRes = await workerHandler.fetch(
      makeCfRequest(
        'https://treasury.example.com.au/wire/pay',
        { headers: { Cookie: strongWithKeyCookie, Accept: 'text/html' } },
        { country: 'AU', asn: 1221 },
      ),
      {},
      { waitUntil: () => undefined },
    );
    expect(workerRes.status).toBe(200);
    expect(workerContextHwk).toBe(true);

    // 3. Action Guard helper verifyPass23Token forwards require_hardware_key in request body
    let capturedBody: Record<string, unknown> = {};
    const mockFetch: typeof fetch = async (_url, init) => {
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return Response.json({
        valid: true,
        user_id: 'usr-hwk-mw-1',
        kyc_lane: 'strong_id_sms_bank',
        kyc_strength: 'strong',
        hardware_key_verified: true,
        country: 'AU',
      });
    };
    const tokenRes = await verifyPass23Token({
      token: 'mock.jwt.token',
      secretKey,
      authOrigin,
      requireHardwareKey: true,
      requiredStrength: 'strong',
      fetchImpl: mockFetch,
    });
    expect(capturedBody.require_hardware_key).toBe(true);
    expect(capturedBody.required_strength).toBe('strong');
    expect(tokenRes.valid).toBe(true);
    expect(tokenRes.hardware_key_verified).toBe(true);
  });

  it('rejects unprefixed 23pass_session dev cookies on HTTPS production requests to defeat subdomain cookie tossing', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const secretKey = 'sk_live_dev_gate_secret_value';
    const fallbackPolicy = {
      hostname: 'bank.example.com.au',
      mode: 'enforce' as const,
      route_strategy: 'protect_listed' as const,
      gate_policy: 'all_traffic' as const,
      min_identity_strength: 'standard' as const,
      protected_routes: [
        { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' as const, unauth_action: 'auto' as const },
      ],
      jwks: bundle.jwks,
    };

    const prodGuard = new Pass23Guard({
      siteKey: 'pk_live_dev_gate',
      secretKey,
      authOrigin: 'https://auth.23pass.com',
      localOnly: true,
      allowInsecureLocalCookie: false,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy,
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const sealedVal = await sealEdgeSessionToken(
      {
        iss: 'https://auth.23pass.com',
        sub: 'usr-tossed',
        aud: 'bank.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti-tossed-1',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      secretKey,
    );

    // Tossed unprefixed `23pass_session=<valid sealed>` MUST be ignored in prod HTTPS!
    const tossedAttempt = await prodGuard.evaluateRequest(
      new Request('https://bank.example.com.au/admin/panel', {
        headers: {
          Cookie: `23pass_session=${sealedVal}`,
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
        },
      }),
    );
    expect(tossedAttempt.action).toBe('respond');
    if (tossedAttempt.action === 'respond') {
      expect(tossedAttempt.response.status).toBe(401);
    }

    // Properly prefixed `__Host-23pass_session=<valid sealed>` IS accepted in prod HTTPS
    const hostPrefixed = await prodGuard.evaluateRequest(
      new Request('https://bank.example.com.au/admin/panel', {
        headers: {
          Cookie: `__Host-23pass_session=${sealedVal}`,
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
        },
      }),
    );
    expect(hostPrefixed.action).toBe('allow');

    // Unprefixed `23pass_session` IS still accepted when allowInsecureLocalCookie is explicitly enabled
    const localGuard = new Pass23Guard({
      siteKey: 'pk_live_dev_gate',
      secretKey,
      authOrigin: 'https://auth.23pass.com',
      localOnly: true,
      allowInsecureLocalCookie: true,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy,
    });
    const localAllowed = await localGuard.evaluateRequest(
      new Request('http://localhost:8787/admin/panel', {
        headers: {
          Cookie: `23pass_session=${sealedVal}`,
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
        },
      }),
    );
    expect(localAllowed.action).toBe('allow');
  });

  it('rejects classical Ed25519 handoff and header JWTs when JWKS includes ML-DSA-87 or requirePqc is enabled', async () => {
    const pqcBundle = await generateTestMlDsa87Bundle();
    const { privateKey: edPriv, publicKey: edPub } = await generateKeyPair('EdDSA', {
      crv: 'Ed25519',
      extractable: true,
    });
    const edPubJwk = { ...(await exportJWK(edPub)), alg: 'EdDSA', kid: 'legacy-eddsa-1', use: 'sig' };

    const nowSec = Math.floor(Date.now() / 1000);
    const classicalToken = await new SignJWT({
      kyc_verified: true,
      kyc_lane: 'default_id_sms',
      kyc_strength: 'standard',
      country: 'AU',
    })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'JWT', kid: 'legacy-eddsa-1' })
      .setIssuer('https://auth.23pass.com')
      .setSubject('usr-classical-downgrade')
      .setAudience('pqc.example.com.au')
      .setJti('jti-classical-1')
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 120)
      .sign(edPriv);

    const pqcToken = await signTestEdgeJwt(
      {
        userId: 'usr-pqc-ok',
        tenantHostname: 'pqc.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: 'https://auth.23pass.com',
        tokenUse: 'callback',
      },
      pqcBundle,
    );

    // Mixed JWKS containing both ML-DSA-87 and a classical EdDSA key:
    // Pass23Guard MUST automatically enforce requirePqc and reject classical downgrade!
    const guard = new Pass23Guard({
      siteKey: 'pk_live_pqc_guard',
      secretKey: 'sk_live_pqc_guard_secret_0123456789abcdefghijklmnopqrstuvwxyz',
      authOrigin: 'https://auth.23pass.com',
      localOnly: true,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname: 'pqc.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'all_traffic',
        protected_routes: [
          { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'json_401' },
        ],
        jwks: { keys: [...pqcBundle.jwks.keys, edPubJwk] },
      },
    });

    const classicalCallback = await guard.evaluateRequest(
      new Request('https://pqc.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-IPCountry': 'AU' },
        body: JSON.stringify({ pass_token: classicalToken, next: '/admin/home' }),
      }),
    );
    expect(classicalCallback.action).toBe('respond');
    if (classicalCallback.action === 'respond') {
      expect(classicalCallback.response.status).toBe(403);
    }

    const classicalHeader = await guard.evaluateRequest(
      new Request('https://pqc.example.com.au/admin/home', {
        headers: {
          'X-23Pass-Token': classicalToken,
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
        },
      }),
    );
    expect(classicalHeader.action).toBe('respond');
    if (classicalHeader.action === 'respond') {
      expect(classicalHeader.response.status).toBe(401);
    }

    const pqcCallback = await guard.evaluateRequest(
      new Request('https://pqc.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-IPCountry': 'AU' },
        body: JSON.stringify({ pass_token: pqcToken.token, next: '/admin/home', mode: 'token' }),
      }),
    );
    expect(pqcCallback.action).toBe('respond');
    if (pqcCallback.action === 'respond') {
      expect(pqcCallback.response.status).toBe(200);
    }

    // Explicit requirePqc: true fails closed even if JWKS only contains classical keys
    const strictClassicalOnlyGuard = new Pass23Guard({
      siteKey: 'pk_live_pqc_strict',
      secretKey: 'sk_live_pqc_strict_secret_0123456789abcdefghijklmnopqrstuvwx',
      authOrigin: 'https://auth.23pass.com',
      localOnly: true,
      requirePqc: true,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname: 'pqc.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'all_traffic',
        protected_routes: [
          { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'json_401' },
        ],
        jwks: { keys: [edPubJwk] },
      },
    });
    const strictReject = await strictClassicalOnlyGuard.evaluateRequest(
      new Request('https://pqc.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-IPCountry': 'AU' },
        body: JSON.stringify({ pass_token: classicalToken, next: '/admin/home' }),
      }),
    );
    expect(strictReject.action).toBe('respond');
    if (strictReject.action === 'respond') {
      expect(strictReject.response.status).toBe(403);
    }
  });

  it('honors session_ttl_days = 0 with a non-persistent browser session cookie and configurable step-up TTL (no 1-day clamp)', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_zero_ttl_secret_123456';

    const makeGuard = (opts?: { sessionDays?: number; actionSessionTtlSeconds?: number; policyTtl?: number }) =>
      new Pass23Guard({
        siteKey: 'pk_live_zero_ttl',
        secretKey,
        authOrigin,
        localOnly: true,
        ...(opts?.sessionDays !== undefined ? { sessionDays: opts.sessionDays } : {}),
        ...(opts?.actionSessionTtlSeconds !== undefined
          ? { actionSessionTtlSeconds: opts.actionSessionTtlSeconds }
          : {}),
        fallbackPolicy: {
          hostname: 'transfers.example.com.au',
          mode: 'enforce',
          route_strategy: 'protect_listed',
          protected_routes: [{ pattern: '/transfers/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'auto' }],
          gate_policy: 'all_traffic',
          min_identity_strength: 'strong',
          session_ttl_days: opts?.policyTtl ?? 0,
          jwks: bundle.jwks,
        },
      });

    // 1. Policy session_ttl_days = 0 -> non-persistent cookie (no Max-Age) with default 900s (15 min) exp
    const defaultZeroGuard = makeGuard({ policyTtl: 0 });
    const zeroGate = await defaultZeroGuard.evaluateRequest(
      new Request('https://transfers.example.com.au/transfers/new', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    const zeroStateCookie =
      zeroGate.action === 'respond'
        ? zeroGate.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state='))
            ?.split(';')[0] ?? ''
        : '';
    const zeroCbStateHash =
      zeroGate.action === 'respond'
        ? new URL(zeroGate.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? undefined
        : undefined;
    const handoff = await signTestEdgeJwt(
      {
        userId: 'usr-wire-1',
        tenantHostname: 'transfers.example.com.au',
        kycLane: 'strong_id_sms_bank',
        kycStrength: 'strong',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: zeroCbStateHash,
      },
      bundle,
    );
    const beforeDefaultSec = Math.floor(Date.now() / 1000);
    const cbDefault = await defaultZeroGuard.evaluateRequest(
      new Request('https://transfers.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'CF-IPCountry': 'AU',
          Cookie: zeroStateCookie,
        },
        body: new URLSearchParams({ pass_token: handoff.token, next: '/transfers/new' }).toString(),
      }),
    );
    expect(cbDefault.action).toBe('respond');
    if (cbDefault.action === 'respond') {
      expect(cbDefault.response.status).toBe(303);
      const setCookie =
        cbDefault.response.headers
          .getSetCookie()
          .find((c) => c.startsWith('__Host-23pass_session=')) ?? '';
      expect(setCookie).toContain('__Host-23pass_session=v2pqc.');
      expect(setCookie).not.toContain('Max-Age=');
      expect(setCookie).toContain('HttpOnly');
      expect(setCookie).toContain('Secure');

      const tokenVal = setCookie.split(';')[0]!.replace('__Host-23pass_session=', '');
      const unsealed = await unsealEdgeSessionToken(tokenVal, secretKey, {
        expectedIssuer: authOrigin,
        expectedAudience: 'transfers.example.com.au',
      });
      expect(unsealed.valid).toBe(true);
      if (unsealed.valid) {
        const ttl = unsealed.claims.exp - beforeDefaultSec;
        expect(ttl).toBeGreaterThanOrEqual(895);
        expect(ttl).toBeLessThanOrEqual(905);
      }
    }

    // 2. Config override sessionDays: 0 + custom actionSessionTtlSeconds: 300 -> 5-minute step-up window (also in JSON token mode)
    const customZeroGuard = makeGuard({ policyTtl: 30, sessionDays: 0, actionSessionTtlSeconds: 300 });
    const beforeCustomSec = Math.floor(Date.now() / 1000);
    const cbJson = await customZeroGuard.evaluateRequest(
      new Request('https://transfers.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
          Cookie: zeroStateCookie,
        },
        body: JSON.stringify({ pass_token: handoff.token, next: '/transfers/new' }),
      }),
    );
    expect(cbJson.action).toBe('respond');
    if (cbJson.action === 'respond') {
      expect(cbJson.response.status).toBe(200);
      const body = (await cbJson.response.json()) as { session_token: string; expires_at: string };
      const expSec = Math.floor(Date.parse(body.expires_at) / 1000);
      expect(expSec - beforeCustomSec).toBeGreaterThanOrEqual(295);
      expect(expSec - beforeCustomSec).toBeLessThanOrEqual(305);
    }
  });

  it('verifies X-23Pass-Signature HMAC-SHA256 headers including dual-signature rotation & replay checks', async () => {
    const secret = 'whsec_test_middleware_secret_1234567890';
    const rawBody = JSON.stringify({ id: 'whd_sdk1', event: 'request.verified' });
    const ts = 1_790_000_000;
    const key = await crypto.subtle.importKey(
      'raw',
      testEncoder.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const sigBuf = await crypto.subtle.sign('HMAC', key, testEncoder.encode(`${ts}.${rawBody}`));
    const sigHex = Array.from(new Uint8Array(sigBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const header = `t=${ts},v1=${'0'.repeat(64)},v1=${sigHex}`;

    expect(
      await verifyPass23WebhookSignature(rawBody, header, secret, { nowUnixSeconds: ts + 30 }),
    ).toEqual({ valid: true, timestamp: ts });

    expect(
      await verifyPass23WebhookSignature(rawBody, header, secret, { nowUnixSeconds: ts + 600 }),
    ).toEqual({ valid: false, timestamp: ts, reason: 'timestamp_out_of_tolerance' });

    expect(
      await verifyPass23WebhookSignature(`${rawBody}!`, header, secret, { nowUnixSeconds: ts + 30 }),
    ).toEqual({ valid: false, timestamp: ts, reason: 'signature_mismatch' });
  });

  it('hardens route-matcher globs, ReDoS resistance, case-insensitivity, matrix params, bypass_paths traversal, and IPv6 CIDR allowlists (CRIT-11, HIGH-24)', async () => {
    const {
      canonicalizePathname,
      compileRouteMatcher,
      isIpInAllowlist,
      matchGlobPattern,
      matchesBypassPath,
    } = await import('./route-matcher.js');

    // 1. `**` matches across multiple segments AND zero intermediate segments (`/**/`)
    expect(matchGlobPattern('/admin/**/settings', '/admin/settings')).toBe(true);
    expect(matchGlobPattern('/admin/**/settings', '/admin/org/team/settings')).toBe(true);
    expect(matchGlobPattern('/admin/*/settings', '/admin/org/team/settings')).toBe(false);
    expect(matchGlobPattern('/admin/*/settings', '/admin/org/settings')).toBe(true);

    // 2. Linear-time ReDoS immunity on pathological pattern/input
    const t0 = performance.now();
    const redosResult = matchGlobPattern(
      '/*/*/*/*/*/*/*/*/*/*/*/*/*/*/*/*/*/*/*/*/a',
      `/${'x/'.repeat(60)}b`,
    );
    expect(redosResult).toBe(false);
    expect(performance.now() - t0).toBeLessThan(100);

    // 3. Protected routes match case-insensitively and strip `;` matrix params
    expect(canonicalizePathname('/Admin;jsessionid=xyz/Users;v=1')).toBe('/Admin/Users');
    const matcher = compileRouteMatcher([
      { pattern: '/admin/**', methods: [], gate_policy: 'all_traffic' },
      { pattern: '/api/*/secrets', methods: ['GET'], gate_policy: 'all_traffic' },
    ]);
    expect(matcher.match(canonicalizePathname('/ADMIN;foo=bar/Panel'), 'GET')).not.toBeNull();
    expect(matcher.match(canonicalizePathname('/API/v1/SECRETS'), 'GET')).not.toBeNull();

    // 4. bypass_paths refuses raw paths containing `..`, `\`, `;`, `%2e`, `%2f`, `%5c`
    expect(matchesBypassPath('/api/public/health', ['/api/public/*'])).toBe(true);
    expect(matchesBypassPath('/api/public/%2e%2e/public/health', ['/api/public/*'])).toBe(false);
    expect(matchesBypassPath('/api/public/../public/health', ['/api/public/*'])).toBe(false);
    expect(matchesBypassPath('/api/public/health;bypass=1', ['/api/public/*'])).toBe(false);
    expect(matchesBypassPath('/api/public\\health', ['/api/public/*'])).toBe(false);

    // 5. IPv6 canonicalization + IPv6 CIDR + IPv4-mapped IPv6
    expect(isIpInAllowlist('2001:0db8:0000:0000:0000:0000:0000:0001', ['2001:db8::1'])).toBe(true);
    expect(isIpInAllowlist('2001:db8:abcd::42', ['2001:db8::/32'])).toBe(true);
    expect(isIpInAllowlist('2001:db9::1', ['2001:db8::/32'])).toBe(false);
    expect(isIpInAllowlist('::ffff:203.0.113.10', ['203.0.113.0/24'])).toBe(true);
  });

  it('hardens Express host trust, localhost dev headers, IP header priority, callback replay/size/state, Worker stripping, Next clearCookies, and crypto edge cases (CRIT-10, HIGH-21, HIGH-23, MED-22)', async () => {
    const {
      createNextMiddleware,
      resolveTrustedClientIp,
      verifyEdgeJwt,
    } = await import('./index.js');
    const bundle = await generateTestMlDsa87Bundle();
    const secretKey = 'sk_live_hardening_suite_secret_0123456789';
    const authOrigin = 'https://auth.23pass.com';

    // 1. Express middleware must NOT trust X-Forwarded-Host when trustForwardedHost is false
    const expressMw = createExpressMiddleware({
      siteKey: 'pk_live_exp_sec',
      secretKey,
      authOrigin,
      localOnly: true,
      trustForwardedHost: false,
      fallbackPolicy: {
        hostname: 'bank.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [
          { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'redirect' },
        ],
        jwks: bundle.jwks,
      },
    });
    const capturedHeaders: Record<string, string | string[]> = {};
    const expressRes = {
      statusCode: 200,
      setHeader(name: string, value: string | string[]) {
        capturedHeaders[name.toLowerCase()] = value;
      },
      end() {},
    };
    await expressMw(
      {
        method: 'GET',
        originalUrl: '/admin/settings',
        protocol: 'https',
        headers: {
          host: 'bank.example.com.au',
          'x-forwarded-host': 'evil.attacker.example',
          'x-forwarded-proto': 'http',
          accept: 'text/html',
        },
      },
      expressRes,
      () => {},
    );
    expect(expressRes.statusCode).toBe(302);
    expect(String(capturedHeaders['location'])).toContain('return_to=https%3A%2F%2Fbank.example.com.au');
    expect(String(capturedHeaders['location'])).not.toContain('evil.attacker.example');

    // 2. Localhost Host header alone must NOT enable X-23Pass-Dev-* headers when allowInsecureLocalCookie is false
    const localProdGuard = new Pass23Guard({
      siteKey: 'pk_live_dev_hdr_off',
      secretKey,
      authOrigin,
      localOnly: true,
      allowInsecureLocalCookie: false,
      trustedGeoProvider: 'none',
      fallbackPolicy: {
        hostname: 'bank.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/banking/*', methods: [], gate_policy: 'foreign_only' }],
      },
    });
    const devHdrRes = await localProdGuard.evaluateRequest(
      new Request('http://localhost:3000/banking/accounts', {
        headers: { 'X-23Pass-Dev-Country': 'AU', Accept: 'application/json' },
      }),
    );
    expect(devHdrRes.action).toBe('respond');

    // 3. resolveTrustedClientIp fails closed on unpinned origin without peerIp unless explicitly opted in,
    //    and ignores CF-Connecting-IP when non-cloudflare & !hasNativeCf (using rightmost XFF behind private proxy or explicit opt-in)
    const nonCfHeaders = new Headers({
      'CF-Connecting-IP': '1.128.0.1',
      'X-Forwarded-For': '1.128.0.1, 8.8.8.8',
    });
    expect(resolveTrustedClientIp(nonCfHeaders, undefined, 'auto', false)).toBeNull();
    const resolvedIpOptIn = resolveTrustedClientIp(nonCfHeaders, undefined, 'auto', false, true);
    expect(resolvedIpOptIn?.normalizedIp).toBe('8.8.8.8');
    const resolvedIpBehindProxy = resolveTrustedClientIp(nonCfHeaders, '10.0.0.5', 'auto', false);
    expect(resolvedIpBehindProxy?.normalizedIp).toBe('8.8.8.8');

    // 4. token_use === 'callback' cannot be used directly on Authorization: Bearer / X-23Pass-Token
    const cbOnlyJwt = await signTestEdgeJwt(
      {
        userId: 'usr-cb-only',
        tenantHostname: 'bank.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );
    const guard = new Pass23Guard({
      siteKey: 'pk_live_cb_hard',
      secretKey,
      authOrigin,
      localOnly: true,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname: 'bank.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' }],
        jwks: bundle.jwks,
      },
    });
    const cbAsBearer = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/admin/panel', {
        headers: { Authorization: `Bearer ${cbOnlyJwt.token}`, 'CF-IPCountry': 'AU' },
      }),
    );
    expect(cbAsBearer.action).toBe('respond');
    if (cbAsBearer.action === 'respond') {
      expect(cbAsBearer.response.status).toBe(401);
    }

    // 5. Callback rejects >64 KB body with 413 and tampered callback state cookie with 403
    const hugeCb = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pass_token: 'a'.repeat(70 * 1024) }),
      }),
    );
    expect(hugeCb.action).toBe('respond');
    if (hugeCb.action === 'respond') {
      expect(hugeCb.response.status).toBe(413);
    }

    const tamperedStateCb = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: '__Host-23pass_cb_state=v1.fake.9999999999.badsig',
        },
        body: JSON.stringify({ pass_token: cbOnlyJwt.token }),
      }),
    );
    expect(tamperedStateCb.action).toBe('respond');
    if (tamperedStateCb.action === 'respond') {
      expect(tamperedStateCb.response.status).toBe(403);
    }

    // 6. Cloudflare Worker handler strips ALL incoming X-23Pass-* headers even when forwardContextHeaders is false
    let seenHeadersNoFwd: Headers | null = null;
    const cfWorkerNoFwd = createCloudflareWorkerHandler({
      config: () => ({
        siteKey: 'pk_live_cf_strip',
        secretKey,
        authOrigin,
        localOnly: true,
        fallbackPolicy: {
          hostname: 'bank.example.com.au',
          mode: 'enforce',
          route_strategy: 'protect_listed',
          protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' }],
        },
      }),
      forwardContextHeaders: false,
      fetchImpl: async (input) => {
        seenHeadersNoFwd = (input instanceof Request ? input : new Request(String(input))).headers;
        return new Response('ok', { status: 200 });
      },
    });
    await cfWorkerNoFwd.fetch(
      makeCfRequest(
        'https://bank.example.com.au/public',
        { headers: { 'X-23Pass-Verified': '1', 'X-23Pass-Break-Glass': 'FAKE' } },
        { country: 'AU', asn: 1221 },
      ),
      {},
      { waitUntil: () => undefined },
    );
    expect(seenHeadersNoFwd!.get('X-23Pass-Verified')).toBeNull();
    expect(seenHeadersNoFwd!.get('X-23Pass-Break-Glass')).toBeNull();

    // 7. Next.js middleware propagates clearCookies with x-middleware-next: 1
    const nowSec = Math.floor(Date.now() / 1000);
    const revCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_rev_next',
        aud: 'bank.example.com.au',
        iat: nowSec - 60,
        exp: nowSec + 3600,
        jti: 'jti_rev_next',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      secretKey,
    );
    const nextMw = createNextMiddleware({
      siteKey: 'pk_live_next_clr',
      secretKey,
      authOrigin,
      localOnly: false,
      trustedGeoProvider: 'cloudflare',
      fetchImpl: async () =>
        Response.json({
          version: 1,
          site_key: 'pk_live_next_clr',
          hostname: 'bank.example.com.au',
          display_name: 'Bank',
          status: 'active',
          mode: 'enforce',
          route_strategy: 'protect_listed',
          protected_routes: [{ pattern: '/banking/*', methods: [], gate_policy: 'foreign_only' }],
          gate_policy: 'foreign_only',
          min_identity_strength: 'standard',
          session_ttl_days: 30,
          block_au_vpns: true,
          allow_verified_bots: false,
          fail_open: false,
          allowed_bot_categories: [],
          bypass_paths: [],
          ip_allowlist: [],
          auth_origin: authOrigin,
          jwks: { keys: [] },
          au_vpn_asns: [],
          revoked_users: { usr_rev_next: nowSec },
          updated_at: new Date().toISOString(),
        }),
    });
    const nextRes = await nextMw(
      new Request('https://bank.example.com.au/banking/home', {
        headers: { 'CF-IPCountry': 'AU', Cookie: `__Host-23pass_session=${revCookie}` },
      }),
    );
    expect(nextRes).toBeDefined();
    expect(nextRes!.headers.get('x-middleware-next')).toBe('1');
    expect(nextRes!.headers.get('Set-Cookie')).toContain('Max-Age=0');

    // 8. Crypto: null protectedHeader returns malformed (no crash) and short secrets rejected
    const nullHdrToken = `${toBase64Url(new TextEncoder().encode('null'))}.${toBase64Url(new TextEncoder().encode('{}'))}.AAAA`;
    const nullCheck = await verifyEdgeJwt(nullHdrToken, bundle.jwks, {
      expectedIssuer: authOrigin,
      expectedAudience: 'bank.example.com.au',
    });
    expect(nullCheck.valid).toBe(false);
    if (!nullCheck.valid) expect(nullCheck.code).toBe('malformed');

    await expect(
      sealEdgeSessionToken(
        {
          iss: authOrigin,
          sub: 'u1',
          aud: 'bank.example.com.au',
          iat: nowSec,
          exp: nowSec + 60,
          jti: 'j1',
          kyc_verified: true,
          kyc_lane: 'default_id_sms',
          country: 'AU',
        },
        'short',
      ),
    ).rejects.toThrow(/at least 16 characters/i);
  });

  it('honors edge X-23Pass-CF-AU-VPN header and opt-in failClosedOnGeoLookupError for pinned CDNs', async () => {
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_edge_vpn_test_secret_12345';
    const nowSec = Math.floor(Date.now() / 1000);
    const snapshot = {
      version: 1 as const,
      site_key: 'pk_live_edge_vpn',
      hostname: 'bank.example.com.au',
      display_name: 'Bank',
      status: 'active' as const,
      mode: 'enforce' as const,
      route_strategy: 'protect_listed' as const,
      protected_routes: [{ pattern: '/banking/*', methods: [], gate_policy: 'foreign_only' as const }],
      gate_policy: 'foreign_only' as const,
      min_identity_strength: 'standard' as const,
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: false,
      allowed_bot_categories: [],
      bypass_paths: [],
      ip_allowlist: [],
      auth_origin: authOrigin,
      jwks: { keys: [] },
      au_vpn_asns: [9009],
      geo_token: 'g1.eyJzayI6InBrX2xpdmVfZWRnZV92cG4ifQ.sig0123456789abcdef',
      updated_at: new Date().toISOString(),
    };

    const failingGeoFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/api/v1/policy')) {
        return new Response(JSON.stringify(snapshot), { status: 200 });
      }
      if (url.endsWith('/api/v1/geo')) {
        return new Response(JSON.stringify({ error: 'geo_db_unavailable' }), { status: 503 });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    };

    // 1. Edge X-23Pass-CF-AU-VPN: 1 forces verification (reason=au_vpn) even on unlisted ASN
    //    when explicitly opted in via trust23PassWorkerHeaders: true (MED-04)
    const guardDefault = new Pass23Guard({
      siteKey: snapshot.site_key,
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      trust23PassWorkerHeaders: true,
      fetchImpl: failingGeoFetch,
    });
    const edgeFlagRes = await guardDefault.evaluateRequest(
      new Request('https://bank.example.com.au/banking/accounts', {
        headers: {
          Accept: 'text/html',
          'CF-IPCountry': 'AU',
          'CF-Connecting-IP': '103.216.220.102',
          'X-23Pass-CF-ASN': '64512',
          'X-23Pass-CF-AU-VPN': '1',
        },
      }),
    );
    expect(edgeFlagRes.action).toBe('respond');
    if (edgeFlagRes.action === 'respond') {
      expect(edgeFlagRes.response.status).toBe(302);
      expect(edgeFlagRes.response.headers.get('Location')).toContain('reason=au_vpn');
    }

    // 2. Default pinned CDN stays fail-open for AU residential when /api/v1/geo returns 503
    const failOpenRes = await guardDefault.evaluateRequest(
      new Request('https://bank.example.com.au/banking/accounts', {
        headers: {
          Accept: 'text/html',
          'CF-IPCountry': 'AU',
          'CF-Connecting-IP': '1.128.0.1',
        },
      }),
    );
    expect(failOpenRes.action).toBe('allow');
    if (failOpenRes.action === 'allow') {
      expect(failOpenRes.context.decision).toBe('domestic_fastpath');
    }

    // 3. Opt-in failClosedOnGeoLookupError fails closed with reason=geo_unverified when /api/v1/geo fails
    const guardStrict = new Pass23Guard({
      siteKey: snapshot.site_key,
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      failClosedOnGeoLookupError: true,
      fetchImpl: failingGeoFetch,
    });
    const failClosedRes = await guardStrict.evaluateRequest(
      new Request('https://bank.example.com.au/banking/accounts', {
        headers: {
          Accept: 'text/html',
          'CF-IPCountry': 'AU',
          'CF-Connecting-IP': '1.128.0.1',
        },
      }),
    );
    expect(failClosedRes.action).toBe('respond');
    if (failClosedRes.action === 'respond') {
      expect(failClosedRes.response.status).toBe(302);
      expect(failClosedRes.response.headers.get('Location')).toContain('reason=geo_unverified');
    }

    // 4. Existing verified AU session cookie is preserved even when failClosedOnGeoLookupError fires
    const existingCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_aussie_ok',
        aud: 'bank.example.com.au',
        iat: nowSec - 60,
        exp: nowSec + 3600,
        jti: 'jti_aussie_ok',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      secretKey,
    );
    const cookieRes = await guardStrict.evaluateRequest(
      new Request('https://bank.example.com.au/banking/accounts', {
        headers: {
          Accept: 'text/html',
          'CF-IPCountry': 'AU',
          'CF-Connecting-IP': '1.128.0.1',
          Cookie: `__Host-23pass_session=${existingCookie}`,
        },
      }),
    );
    expect(cookieRes.action).toBe('allow');
    if (cookieRes.action === 'allow') {
      expect(cookieRes.context.decision).toBe('verified_cookie');
    }
  });

  it('blocks %25 bypass_paths, ignores spoofed ASN headers when running pinned-CDN AU-VPN geo lookups, and fails closed in auto mode on missing IP', async () => {
    const authOrigin = 'https://auth.23pass.com';
    let geoLookupCalls = 0;

    const basePolicy = {
      version: 1,
      site_key: 'pk_live_sec_mw',
      hostname: 'bank.example.com.au',
      display_name: 'Bank Example',
      status: 'active' as const,
      mode: 'enforce' as const,
      route_strategy: 'protect_listed' as const,
      protected_routes: [
        { pattern: '/banking/*', methods: [], gate_policy: 'foreign_only' as const, unauth_action: 'auto' as const },
      ],
      bypass_paths: ['/banking/public/*'],
      gate_policy: 'foreign_only' as const,
      min_identity_strength: 'standard' as const,
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: false,
      allowed_bot_categories: [],
      ip_allowlist: [],
      jwks: { keys: [] },
      geo_token: 'g1.eyJzayI6InBrX2xpdmVfc2VjX213In0.sig0123456789abcdef',
      au_vpn_asns: [212238],
      auth_origin: authOrigin,
      updated_at: new Date().toISOString(),
    };

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/api/v1/policy')) {
        return new Response(JSON.stringify(basePolicy), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/api/v1/geo')) {
        geoLookupCalls += 1;
        return new Response(JSON.stringify({ country: 'AU', asn: 212238, is_au_vpn: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('Not found', { status: 404 });
    };

    // 1. Double-encoded %25 under bypass_paths MUST NOT bypass protection
    const cfGuard = new Pass23Guard({
      siteKey: 'pk_live_sec_mw',
      secretKey: 'sk_live_sec_mw_secret',
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      fetchImpl: mockFetch,
    });
    const doubleEnc = await cfGuard.evaluateRequest(
      new Request('https://bank.example.com.au/banking/public/%252e%252e/admin', {
        headers: { 'CF-IPCountry': 'US', Accept: 'application/json' },
      }),
    );
    expect(doubleEnc.action).toBe('respond');
    if (doubleEnc.action === 'respond') expect(doubleEnc.response.status).toBe(401);

    // 2. Spoofed X-23Pass-CF-ASN: 1221 MUST NOT suppress /api/v1/geo AU-VPN lookup on pinned CDN
    const spoofedAsnRes = await cfGuard.evaluateRequest(
      new Request('https://bank.example.com.au/banking/accounts', {
        headers: {
          'CF-IPCountry': 'AU',
          'CF-Connecting-IP': '103.216.220.5',
          'X-23Pass-CF-ASN': '1221',
          Accept: 'application/json',
        },
      }),
    );
    expect(geoLookupCalls).toBe(1);
    expect(spoofedAsnRes.action).toBe('respond');
    if (spoofedAsnRes.action === 'respond') expect(spoofedAsnRes.response.status).toBe(401);

    // 3. Auto mode with geo_token and missing/private IP blocks spoofed CF-IPCountry: AU domestic fast-path
    const autoGuard = new Pass23Guard({
      siteKey: 'pk_live_sec_mw',
      secretKey: 'sk_live_sec_mw_secret',
      authOrigin,
      trustedGeoProvider: 'auto',
      fetchImpl: mockFetch,
    });
    const spoofedAutoAu = await autoGuard.evaluateRequest(
      new Request('https://bank.example.com.au/banking/accounts', {
        headers: {
          'CF-IPCountry': 'AU',
          'X-Forwarded-For': '10.0.0.5',
          Accept: 'application/json',
        },
      }),
    );
    expect(spoofedAutoAu.action).toBe('respond');
    if (spoofedAutoAu.action === 'respond') {
      expect(spoofedAutoAu.response.status).toBe(401);
      const body = (await spoofedAutoAu.response.json()) as { verify_url?: string };
      expect(body.verify_url).toContain('reason=geo_unverified');
    }
  });

  it('syncs Dashboard fail_open in verifyPass23Token (on in Monitor onboarding -> off on Enforce) without bypassing live rejections', async () => {
    const secretKey = 'sk_live_action_fail_open_sync_test_001';
    const authOrigin = 'https://auth.example.test';
    let receivedEmptyToken = false;

    // 1. Monitor onboarding: empty token is forwarded to /api/v1/verify and server returns monitor_pass + fail_open: true
    const monitorRes = await verifyPass23Token({
      token: '',
      secretKey,
      authOrigin,
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as { token?: string };
        receivedEmptyToken = body.token === '';
        return Response.json({
          valid: true,
          code: 'monitor_missing_token',
          kyc_lane: 'monitor_pass',
          kyc_verified: false,
          fail_open: true,
        });
      },
    });
    expect(receivedEmptyToken).toBe(true);
    expect(monitorRes.valid).toBe(true);
    expect(monitorRes.kyc_lane).toBe('monitor_pass');
    expect(monitorRes.fail_open).toBe(true);

    // 2. Subsequent network outage inherits cached Dashboard fail_open: true (zero code changes)
    const outageFailOpen = await verifyPass23Token({
      token: '',
      secretKey,
      authOrigin,
      fetchImpl: async () => {
        throw new Error('ECONNRESET');
      },
    });
    expect(outageFailOpen.valid).toBe(true);
    expect(outageFailOpen.fail_open).toBe(true);
    expect(outageFailOpen.code).toBe('fail_open_network_error');

    // 3. HTTP 503 outage also fails open while Dashboard fail_open is true
    const upstream503FailOpen = await verifyPass23Token({
      token: 'some-token-12345',
      secretKey,
      authOrigin,
      fetchImpl: async () => new Response('Service Unavailable', { status: 503 }),
    });
    expect(upstream503FailOpen.valid).toBe(true);
    expect(upstream503FailOpen.fail_open).toBe(true);
    expect(upstream503FailOpen.code).toBe('fail_open_upstream_error');

    // 4. Even while fail_open is true, explicit token rejections when 23Pass IS reachable are NEVER bypassed
    const liveReject = await verifyPass23Token({
      token: '',
      secretKey,
      authOrigin,
      failOpen: true,
      fetchImpl: async () =>
        Response.json(
          { valid: false, code: 'missing_token', error: 'Missing 23pass_token.', fail_open: true },
          { status: 400 },
        ),
    });
    expect(liveReject.valid).toBe(false);
    expect(liveReject.code).toBe('missing_token');

    // 5. After clicking Enforce in Dashboard, /api/v1/verify returns fail_open: false -> next outage fails closed automatically!
    const enforceSync = await verifyPass23Token({
      token: 'valid-enforced-tok-1234',
      secretKey,
      authOrigin,
      fetchImpl: async () =>
        Response.json({
          valid: true,
          kyc_lane: 'default_id_sms',
          kyc_verified: true,
          fail_open: false,
        }),
    });
    expect(enforceSync.valid).toBe(true);
    expect(enforceSync.fail_open).toBe(false);

    const postEnforceOutage = await verifyPass23Token({
      token: 'valid-enforced-tok-1234',
      secretKey,
      authOrigin,
      fetchImpl: async () => {
        throw new Error('ETIMEDOUT');
      },
    });
    expect(postEnforceOutage.valid).toBe(false);
    expect(postEnforceOutage.code).toBe('network_error');
  });

  it('closes Login CSRF in Express urlencoded callbacks and tightens JSON callback Sec-Fetch-Site/Origin verification (MED-07)', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_med07_csrf_secret_0123456789';

    const makeMint = async (userId: string) =>
      signTestEdgeJwt(
        {
          userId,
          tenantHostname: 'app.example.com.au',
          kycLane: 'default_id_sms',
          kycStrength: 'standard',
          country: 'AU',
          issuer: authOrigin,
          tokenUse: 'callback',
        },
        bundle,
      );

    const expressMw = createExpressMiddleware({
      siteKey: 'pk_live_med07_exp',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' }],
        jwks: bundle.jwks,
      },
    });

    // 1. Express pre-parsed urlencoded form POST WITHOUT callback state cookie MUST NOT be converted to JSON -> 403!
    const formTok = await makeMint('usr-csrf-form');
    let formBody = '';
    const formRes = {
      statusCode: 200,
      setHeader() {},
      end(b?: string) {
        formBody = b ?? '';
      },
    };
    await expressMw(
      {
        method: 'POST',
        originalUrl: '/__23pass/callback',
        protocol: 'https',
        headers: {
          host: 'app.example.com.au',
          'content-type': 'application/x-www-form-urlencoded',
          'sec-fetch-site': 'cross-site',
          'cf-ipcountry': 'AU',
        },
        body: { pass_token: formTok.token, next: '/admin/panel' },
      },
      formRes,
      () => {},
    );
    expect(formRes.statusCode).toBe(403);
    expect(JSON.parse(formBody)).toMatchObject({ code: 'missing_callback_state' });

    // 2. Express JSON POST with Sec-Fetch-Site: same-origin still works
    const jsonSameOriginTok = await makeMint('usr-json-so');
    const jsonResHeaders: Record<string, string | string[]> = {};
    const jsonRes = {
      statusCode: 200,
      setHeader(name: string, value: string | string[]) {
        jsonResHeaders[name.toLowerCase()] = value;
      },
      end() {},
    };
    await expressMw(
      {
        method: 'POST',
        originalUrl: '/__23pass/callback',
        protocol: 'https',
        headers: {
          host: 'app.example.com.au',
          'content-type': 'application/json',
          'sec-fetch-site': 'same-origin',
          'cf-ipcountry': 'AU',
        },
        body: { pass_token: jsonSameOriginTok.token, next: '/admin/panel' },
      },
      jsonRes,
      () => {},
    );
    expect(jsonRes.statusCode).toBe(303);

    const guard = new Pass23Guard({
      siteKey: 'pk_live_med07_guard',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' }],
        jwks: bundle.jwks,
      },
    });

    // 3. Sibling subdomain (`Sec-Fetch-Site: same-site`) JSON POST without cb_state -> 403!
    const sameSiteTok = await makeMint('usr-same-site');
    const sameSiteRes = await guard.evaluateRequest(
      new Request('https://app.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Sec-Fetch-Site': 'same-site',
          Origin: 'https://evil.app.example.com.au',
          'CF-IPCountry': 'AU',
        },
        body: JSON.stringify({ pass_token: sameSiteTok.token, next: '/admin/panel' }),
      }),
    );
    expect(sameSiteRes.action).toBe('respond');
    if (sameSiteRes.action === 'respond') {
      expect(sameSiteRes.response.status).toBe(403);
      expect(await sameSiteRes.response.json()).toMatchObject({ code: 'missing_callback_state' });
    }

    // 4. JSON POST missing BOTH Sec-Fetch-Site and Origin without cb_state -> 403!
    const bareJsonTok = await makeMint('usr-bare-json');
    const bareJsonRes = await guard.evaluateRequest(
      new Request('https://app.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-IPCountry': 'AU',
        },
        body: JSON.stringify({ pass_token: bareJsonTok.token, next: '/admin/panel' }),
      }),
    );
    expect(bareJsonRes.action).toBe('respond');
    if (bareJsonRes.action === 'respond') {
      expect(bareJsonRes.response.status).toBe(403);
      expect(await bareJsonRes.response.json()).toMatchObject({ code: 'missing_callback_state' });
    }

    // 5. Legacy browser JSON POST (absent Sec-Fetch-Site, exact canonical Origin) -> 303!
    const originOkTok = await makeMint('usr-origin-ok');
    const originOkRes = await guard.evaluateRequest(
      new Request('https://app.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://app.example.com.au',
          'CF-IPCountry': 'AU',
        },
        body: JSON.stringify({ pass_token: originOkTok.token, next: '/admin/panel' }),
      }),
    );
    expect(originOkRes.action).toBe('respond');
    if (originOkRes.action === 'respond') {
      expect(originOkRes.response.status).toBe(303);
    }
  });

  it('matches matrix-param & encoded dot-segment uncollapsed paths on protect_listed with strictest-wins merge (MED-08)', async () => {
    const { normalizeUncollapsedPathname } = await import('./route-matcher.js');
    expect(normalizeUncollapsedPathname('/admin/..;x/users/')).toBe('/admin/..;x/users');
    expect(normalizeUncollapsedPathname('/api//users/%2e%2e/profile/')).toBe('/api/users/%2e%2e/profile');

    const guard = new Pass23Guard({
      siteKey: 'pk_live_med08',
      secretKey: 'sk_live_med08_secret_0123456789',
      authOrigin: 'https://auth.23pass.com',
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        min_identity_strength: 'standard',
        protected_routes: [
          { pattern: '/public/*', methods: [], gate_policy: 'foreign_only', min_identity_strength: 'lite', unauth_action: 'redirect' },
          { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', min_identity_strength: 'strong', unauth_action: 'block_403' },
          { pattern: '/api/users/*', methods: [], gate_policy: 'all_traffic', min_identity_strength: 'standard', unauth_action: 'json_401' },
        ],
        bypass_paths: ['/public/*'],
      },
    });

    // Matrix param `..;x` and encoded `%2e%2e` must STILL match protected prefixes!
    for (const tricky of [
      '/admin/..;x/users',
      '/%61dmin/..;x/users',
      '/admin;v=1/..;x/users',
    ]) {
      const res = await guard.evaluateRequest(
        new Request(`https://app.example.com.au${tricky}`, {
          headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
        }),
      );
      expect(res.action).toBe('respond');
      if (res.action === 'respond') {
        expect(res.response.status).toBe(403);
      }
    }

    // Double-encoded %252e%252e survives WHATWG Request URL parsing and must still match /api/users/*
    const doubleEncodedDotRes = await guard.evaluateRequest(
      new Request('https://app.example.com.au/api/users/%252e%252e/profile', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(doubleEncodedDotRes.action).toBe('respond');
    if (doubleEncodedDotRes.action === 'respond') {
      expect(doubleEncodedDotRes.response.status).toBe(401);
    }

    // Single-encoded %2e%2e forwarded via rawPathname (e.g. Express req.originalUrl / reverse proxy)
    // must ALSO match /api/users/* even though WHATWG `new Request()` collapses `%2e%2e`
    const rawEncodedDotRes = await guard.evaluateRequest(
      new Request('https://app.example.com.au/api/users/%2e%2e/profile', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
      { rawPathname: '/api/users/%2e%2e/profile' },
    );
    expect(rawEncodedDotRes.action).toBe('respond');
    if (rawEncodedDotRes.action === 'respond') {
      expect(rawEncodedDotRes.response.status).toBe(401);
    }

    // Express middleware passes req.originalUrl path as rawPathname so `/api/users/%2e%2e/profile` is caught!
    const expressMed08 = createExpressMiddleware({
      siteKey: 'pk_live_med08_exp',
      secretKey: 'sk_live_med08_secret_0123456789',
      authOrigin: 'https://auth.23pass.com',
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [
          { pattern: '/api/users/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'json_401' },
        ],
      },
    });
    const expDotRes = { statusCode: 200, setHeader() {}, end() {} };
    let expDotNext = false;
    await expressMed08(
      {
        method: 'GET',
        originalUrl: '/api/users/%2e%2e/profile',
        protocol: 'https',
        headers: { host: 'app.example.com.au', 'cf-ipcountry': 'AU', accept: 'application/json' },
      },
      expDotRes,
      () => {
        expDotNext = true;
      },
    );
    expect(expDotNext).toBe(false);
    expect(expDotRes.statusCode).toBe(401);

    // Overlapping match across canonical (`/admin/panel`) and uncollapsed (`/public/../admin/panel`):
    // strictest-wins merges /admin/* (all_traffic + block_403) over /public/* (foreign_only + redirect)
    const overlapRes = await guard.evaluateRequest(
      new Request('https://app.example.com.au/public/../admin/panel', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
      { rawPathname: '/public/../admin/panel' },
    );
    expect(overlapRes.action).toBe('respond');
    if (overlapRes.action === 'respond') {
      expect(overlapRes.response.status).toBe(403);
    }
  });

  it('refuses spoofed CDN geo headers in auto mode when edge geo is disabled/unavailable or under failOpen: true (MED-09)', async () => {
    const authOrigin = 'https://auth.23pass.com';
    const basePolicy = {
      version: 1,
      site_key: 'pk_live_med09',
      hostname: 'shop.example.com.au',
      display_name: 'Shop',
      status: 'active' as const,
      mode: 'enforce' as const,
      route_strategy: 'protect_listed' as const,
      protected_routes: [
        { pattern: '/checkout/*', methods: [], gate_policy: 'foreign_only' as const, unauth_action: 'json_401' as const },
      ],
      gate_policy: 'foreign_only' as const,
      min_identity_strength: 'standard' as const,
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: true,
      allowed_bot_categories: [],
      bypass_paths: [],
      ip_allowlist: [],
      auth_origin: authOrigin,
      jwks: { keys: [] },
      au_vpn_asns: [9009],
      geo_token: 'g1.eyJzayI6InBrX2xpdmVfbWVkMDkifQ.sig0123456789abcdef',
      updated_at: new Date().toISOString(),
    };

    // 1. geoLookup: false in auto mode -> spoofed CF-IPCountry: AU MUST NOT grant domestic_fastpath
    const noGeoGuard = new Pass23Guard({
      siteKey: 'pk_live_med09',
      secretKey: 'sk_live_med09_secret_0123456789',
      authOrigin,
      trustedGeoProvider: 'auto',
      geoLookup: false,
      localOnly: true,
      fallbackPolicy: basePolicy,
    });
    const noGeoRes = await noGeoGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(noGeoRes.action).toBe('respond');
    if (noGeoRes.action === 'respond') {
      expect(noGeoRes.response.status).toBe(401);
      expect(((await noGeoRes.response.json()) as { verify_url?: string }).verify_url).toContain(
        'reason=geo_unverified',
      );
    }

    // 2. failOpen: true + /api/v1/geo 503 outage in auto mode -> spoofed CF-IPCountry: AU MUST NOT forge domestic_fastpath
    const failOpenGuard = new Pass23Guard({
      siteKey: 'pk_live_med09',
      secretKey: 'sk_live_med09_secret_0123456789',
      authOrigin,
      trustedGeoProvider: 'auto',
      failOpen: true,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/api/v1/policy')) return Response.json(basePolicy, { status: 200 });
        if (url.endsWith('/api/v1/geo')) return new Response('down', { status: 503 });
        return new Response('not found', { status: 404 });
      },
    });
    const outageRes = await failOpenGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
      { peerIp: '1.128.42.19' },
    );
    expect(outageRes.action).toBe('respond');
    if (outageRes.action === 'respond') {
      expect(outageRes.response.status).toBe(401);
      expect(((await outageRes.response.json()) as { verify_url?: string }).verify_url).toContain(
        'reason=geo_unverified',
      );
    }
  });

  it('enforces options.expectedTokenUse in @23pass/node unsealEdgeSessionToken & verifyEdgeJwt (INFO-05) and includes security flags in cached guard keys (INFO-03)', async () => {
    const { verifyEdgeJwt } = await import('./crypto.js');
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com';
    const secret = 'sk_live_info05_token_use_secret_0123456789';
    const nowSec = Math.floor(Date.now() / 1000);

    const sealed = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr-info05',
        aud: 'app.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti-info05',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
      },
      secret,
    );
    expect(
      (
        await unsealEdgeSessionToken(sealed, secret, {
          expectedIssuer: authOrigin,
          expectedAudience: 'app.example.com.au',
          expectedTokenUse: 'session',
        })
      ).valid,
    ).toBe(true);

    const badSessionUse = await unsealEdgeSessionToken(sealed, secret, {
      expectedIssuer: authOrigin,
      expectedAudience: 'app.example.com.au',
      expectedTokenUse: 'callback',
    });
    expect(badSessionUse.valid).toBe(false);
    if (!badSessionUse.valid) expect(badSessionUse.code).toBe('invalid_claims');

    const cbJwt = await signTestEdgeJwt(
      {
        userId: 'usr-info05-jwt',
        tenantHostname: 'app.example.com.au',
        kycLane: 'default_id_sms',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );
    const badJwtUse = await verifyEdgeJwt(cbJwt.token, bundle.jwks, {
      expectedIssuer: authOrigin,
      expectedAudience: 'app.example.com.au',
      expectedTokenUse: 'session',
    });
    expect(badJwtUse.valid).toBe(false);
    if (!badJwtUse.valid) expect(badJwtUse.code).toBe('invalid_claims');

    // INFO-03: getOrCreateCachedGuard distinguishes requireCallbackState & trustForwardedHeadersWithoutPeerIp
    const sharedFallback = {
      hostname: 'app.example.com.au',
      mode: 'enforce' as const,
      route_strategy: 'protect_listed' as const,
      protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' as const }],
      jwks: bundle.jwks,
    };
    const honoFactory = createHonoMiddleware<{ requireCbState: boolean }>((c) => ({
      siteKey: 'pk_live_cache_key',
      secretKey: secret,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      requireCallbackState: c.env.requireCbState,
      fallbackPolicy: sharedFallback,
    }));

    const tok1 = await signTestEdgeJwt(
      {
        userId: 'usr-cache-1',
        tenantHostname: 'app.example.com.au',
        kycLane: 'default_id_sms',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );
    const tok2 = await signTestEdgeJwt(
      {
        userId: 'usr-cache-2',
        tenantHostname: 'app.example.com.au',
        kycLane: 'default_id_sms',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );

    const strictRes = await honoFactory(
      {
        env: { requireCbState: true },
        req: {
          raw: new Request('https://app.example.com.au/__23pass/callback', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-IPCountry': 'AU' },
            body: new URLSearchParams({ pass_token: tok1.token, next: '/admin' }).toString(),
          }),
        },
        set() {},
      },
      async () => {},
    );
    expect(strictRes?.status).toBe(403);

    const relaxedRes = await honoFactory(
      {
        env: { requireCbState: false },
        req: {
          raw: new Request('https://app.example.com.au/__23pass/callback', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-IPCountry': 'AU' },
            body: new URLSearchParams({ pass_token: tok2.token, next: '/admin' }).toString(),
          }),
        },
        set() {},
      },
      async () => {},
    );
    expect(relaxedRes?.status).toBe(303);
  });

  it('batches Route Guard metrics to POST /api/v1/metrics using matched route_pattern only, honors reportMetrics: false, and stays fail-silent', async () => {
    const authOrigin = 'https://auth.23pass.com';
    const { jwks } = await generateTestMlDsa87Bundle();
    const policy: SdkPolicySnapshot = {
      version: 1,
      site_key: 'pk_live_metrics',
      hostname: 'shop.example.com.au',
      display_name: 'Shop Metrics',
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [
        { pattern: '/checkout/*', methods: ['GET'], unauth_action: 'redirect' },
        { pattern: '/api/orders/*', methods: ['POST'], unauth_action: 'json_401' },
      ],
      gate_policy: 'foreign_only',
      min_identity_strength: 'standard',
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: false,
      allowed_bot_categories: [],
      bypass_paths: [],
      ip_allowlist: [],
      auth_origin: authOrigin,
      jwks,
      au_vpn_asns: [212238],
      updated_at: new Date().toISOString(),
    };

    const postedBatches: Array<{ auth: string | null; body: any }> = [];
    const guard = new Pass23Guard({
      siteKey: 'pk_live_metrics',
      secretKey: 'sk_live_metrics_secret',
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: policy,
      fetchImpl: async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.endsWith('/api/v1/policy')) {
          return Response.json(policy, { status: 200 });
        }
        if (url.endsWith('/api/v1/metrics')) {
          const headers = new Headers(init?.headers);
          postedBatches.push({
            auth: headers.get('Authorization'),
            body: JSON.parse(String(init?.body ?? '{}')),
          });
          return Response.json({ ok: true, routes_ingested: 1, geos_ingested: 1 }, { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });

    // 1. Foreign browser visit with PII in URL path & query -> must only record '/checkout/*'
    const blockRes = await guard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/alice@example.com?card=4242', {
        method: 'GET',
        headers: { 'CF-IPCountry': 'US', Accept: 'text/html' },
      }),
    );
    expect(blockRes.action).toBe('respond');
    expect(blockRes.action === 'respond' && blockRes.response.status).toBe(302);

    // 2. Clean AU residential visitor -> domestic_fastpath
    const auRes = await guard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/cart', {
        method: 'GET',
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(auRes.action).toBe('allow');

    // 3. Unmatched public page -> must NOT be recorded
    const pubRes = await guard.evaluateRequest(
      new Request('https://shop.example.com.au/about', {
        method: 'GET',
        headers: { 'CF-IPCountry': 'US', Accept: 'text/html' },
      }),
    );
    expect(pubRes.action).toBe('allow');

    await guard.flushMetrics();
    expect(postedBatches).toHaveLength(1);
    expect(postedBatches[0]!.auth).toBe('Bearer sk_live_metrics_secret');
    const serialized = JSON.stringify(postedBatches[0]!.body);
    expect(serialized).not.toContain('alice@example.com');
    expect(serialized).not.toContain('4242');
    expect(postedBatches[0]!.body.routes).toHaveLength(1);
    expect(postedBatches[0]!.body.routes[0]).toMatchObject({
      route_pattern: '/checkout/*',
      total_requests: 2,
      visitors_count: 2,
      blocks_total: 1,
      blocks_redirect: 1,
      domestic_fastpath: 1,
      reason_foreign: 1,
    });
    expect(postedBatches[0]!.body.geos).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ country: 'US', blocks_total: 1, visitors_count: 1 }),
        expect.objectContaining({ country: 'AU', domestic_fastpath: 1, visitors_count: 1 }),
      ]),
    );

    // 4. Opt-out `reportMetrics: false` sends zero metrics
    let optOutMetricsCalls = 0;
    const quietGuard = new Pass23Guard({
      siteKey: 'pk_live_metrics',
      secretKey: 'sk_live_metrics_secret',
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      reportMetrics: false,
      fallbackPolicy: policy,
      fetchImpl: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.endsWith('/api/v1/policy')) return Response.json(policy, { status: 200 });
        if (url.endsWith('/api/v1/metrics')) optOutMetricsCalls += 1;
        return new Response('ok', { status: 200 });
      },
    });
    await quietGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/item', {
        method: 'GET',
        headers: { 'CF-IPCountry': 'US', Accept: 'text/html' },
      }),
    );
    await quietGuard.flushMetrics();
    expect(optOutMetricsCalls).toBe(0);

    // 5. Fail-silent on network outage during flushMetrics()
    const failingGuard = new Pass23Guard({
      siteKey: 'pk_live_metrics',
      secretKey: 'sk_live_metrics_secret',
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: policy,
      fetchImpl: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.endsWith('/api/v1/policy')) return Response.json(policy, { status: 200 });
        throw new Error('simulated network outage');
      },
    });
    const out = await failingGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/item', {
        method: 'GET',
        headers: { 'CF-IPCountry': 'US', Accept: 'text/html' },
      }),
    );
    expect(out.action).toBe('respond');
    await expect(failingGuard.flushMetrics()).resolves.toBeUndefined();
  });

  it('recovers cross-site HTML form POST via 1-shot same-origin retry (Brave iOS / Safari ITP) without weakening Login CSRF defense', async () => {
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_cb_retry_secret_0123456789';
    const bundle = await generateTestMlDsa87Bundle();
    const policy = {
      hostname: 'try23pass.com.au',
      mode: 'enforce' as const,
      route_strategy: 'protect_listed' as const,
      protected_routes: [{ pattern: '/transfers*', methods: [], gate_policy: 'all_traffic' as const }],
      jwks: bundle.jwks,
    };
    const guard = new Pass23Guard({
      siteKey: 'pk_live_cb_retry',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: policy,
    });

    // 1. Initial gated redirect sets __Host-23pass_cb_state with 30-minute TTL (Max-Age=1800)
    const gateRes = await guard.evaluateRequest(
      new Request('https://try23pass.com.au/transfers', {
        method: 'GET',
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(gateRes.action).toBe('respond');
    const rawStateSetCookie =
      gateRes.action === 'respond'
        ? (gateRes.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state=')) ?? '')
        : '';
    expect(rawStateSetCookie).toContain('Max-Age=1800');
    expect(rawStateSetCookie).toContain('SameSite=None');
    expect(rawStateSetCookie).toContain('Secure');
    const validStateCookie = rawStateSetCookie.split(';')[0]!;
    const braveCbStateHash =
      gateRes.action === 'respond'
        ? new URL(gateRes.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? undefined
        : undefined;

    const minted = await signTestEdgeJwt(
      {
        userId: 'usr-brave-ios',
        tenantHostname: 'try23pass.com.au',
        kycLane: 'default_id_biometric',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: braveCbStateHash,
      },
      bundle,
    );

    // 2. Cross-site browser HTML POST without state cookie (e.g. Brave iOS Shields withheld SameSite=None)
    //    returns 200 same-origin auto-submit form (cb_retry=1) with NO Set-Cookie and WITHOUT consuming JTI
    const crossSiteBounce = await guard.evaluateRequest(
      new Request('https://try23pass.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'text/html,application/xhtml+xml',
          'Sec-Fetch-Site': 'cross-site',
          'Sec-Fetch-Dest': 'document',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: minted.token, next: '/transfers' }).toString(),
      }),
    );
    expect(crossSiteBounce.action).toBe('respond');
    if (crossSiteBounce.action === 'respond') {
      expect(crossSiteBounce.response.status).toBe(200);
      expect(crossSiteBounce.response.headers.get('Content-Type')).toContain('text/html');
      expect(crossSiteBounce.response.headers.get('X-Frame-Options')).toBe('DENY');
      expect(crossSiteBounce.response.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'none'");
      expect(crossSiteBounce.response.headers.getSetCookie()).toEqual([]);
      const html = await crossSiteBounce.response.text();
      expect(html).toContain('name="cb_retry" value="1"');
      expect(html).toContain('action="/__23pass/callback"');
    }

    // 3. Browser immediately submits same-origin POST (now carrying first-party __Host-23pass_cb_state)
    //    -> JTI was NOT consumed on bounce, so redemption succeeds with 303 + session cookie!
    const sameOriginRetryOk = await guard.evaluateRequest(
      new Request('https://try23pass.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'text/html,application/xhtml+xml',
          'Sec-Fetch-Site': 'same-origin',
          'Sec-Fetch-Dest': 'document',
          Cookie: validStateCookie,
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({
          pass_token: minted.token,
          next: '/transfers',
          cb_retry: '1',
        }).toString(),
      }),
    );
    expect(sameOriginRetryOk.action).toBe('respond');
    if (sameOriginRetryOk.action === 'respond') {
      expect(sameOriginRetryOk.response.status).toBe(303);
      expect(sameOriginRetryOk.response.headers.get('Location')).toBe('/transfers');
      expect(
        sameOriginRetryOk.response.headers
          .getSetCookie()
          .some((c) => c.startsWith('__Host-23pass_session=')),
      ).toBe(true);
    }

    // 4. Login CSRF / uninitiated browser: same-origin retry STILL missing __Host-23pass_cb_state
    //    is strictly rejected 403 (NO session cookie!) with a friendly HTML recovery button
    const csrfMint = await signTestEdgeJwt(
      {
        userId: 'usr-csrf-attacker',
        tenantHostname: 'try23pass.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );
    const csrfRetryFail = await guard.evaluateRequest(
      new Request('https://try23pass.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'text/html',
          'Sec-Fetch-Site': 'same-origin',
          'Sec-Fetch-Dest': 'document',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({
          pass_token: csrfMint.token,
          next: '/transfers',
          cb_retry: '1',
        }).toString(),
      }),
    );
    expect(csrfRetryFail.action).toBe('respond');
    if (csrfRetryFail.action === 'respond') {
      expect(csrfRetryFail.response.status).toBe(403);
      expect(csrfRetryFail.response.headers.get('Content-Type')).toContain('text/html');
      expect(csrfRetryFail.response.headers.getSetCookie()).toEqual([]);
      const errHtml = await csrfRetryFail.response.text();
      expect(errHtml).toContain('href="/transfers"');
      expect(errHtml).toContain('try23pass.com.au');
    }

    // 5. Hidden iframe submission (Sec-Fetch-Dest: iframe) NEVER receives the same-origin bounce
    const iframeRes = await guard.evaluateRequest(
      new Request('https://try23pass.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'text/html',
          'Sec-Fetch-Site': 'cross-site',
          'Sec-Fetch-Dest': 'iframe',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: csrfMint.token, next: '/transfers' }).toString(),
      }),
    );
    expect(iframeRes.action).toBe('respond');
    if (iframeRes.action === 'respond') {
      expect(iframeRes.response.status).toBe(403);
      expect(await iframeRes.response.json()).toMatchObject({ code: 'missing_callback_state' });
    }

    // 6. Remote verify fallback (no jwkResolver): bounces BEFORE calling remote /api/v1/verify so JTI is not burned
    let remoteVerifyCalls = 0;
    const remoteGuard = new Pass23Guard({
      siteKey: 'pk_live_cb_retry_remote',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'try23pass.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/transfers*', methods: [], gate_policy: 'all_traffic' }],
      },
      fetchImpl: async () => {
        remoteVerifyCalls += 1;
        return Response.json({
          valid: true,
          user_id: 'usr-remote-brave',
          jti: 'jti-remote-brave',
          kyc_lane: 'default_id_biometric',
          kyc_strength: 'standard',
          country: 'AU',
        });
      },
    });
    const remoteBounce = await remoteGuard.evaluateRequest(
      new Request('https://try23pass.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'text/html',
          'Sec-Fetch-Site': 'cross-site',
          'Sec-Fetch-Dest': 'document',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: csrfMint.token, next: '/transfers' }).toString(),
      }),
    );
    expect(remoteBounce.action).toBe('respond');
    if (remoteBounce.action === 'respond') {
      expect(remoteBounce.response.status).toBe(200);
    }
    expect(remoteVerifyCalls).toBe(0);
  });

  it('revokes geo-bound sessions on Cloudflare Tor sentinel T1 (HIGH-06)', async () => {
    const secretKey = 'sk_live_tor_t1_geojump_secret_key_1234';
    const authOrigin = 'https://auth.23pass.com';
    const nowSec = Math.floor(Date.now() / 1000);
    const guard = new Pass23Guard({
      siteKey: 'pk_live_tor_t1',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'vault.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/account/*', methods: [], gate_policy: 'all_traffic' }],
      },
    });
    const sessionCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_tor_check',
        aud: 'vault.example.com.au',
        iat: nowSec - 30,
        exp: nowSec + 3600,
        jti: 'jti_tor_check',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      secretKey,
    );

    const auOk = await guard.evaluateRequest(
      new Request('https://vault.example.com.au/account/profile', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
          Cookie: `__Host-23pass_session=${sessionCookie}`,
        },
      }),
    );
    expect(auOk.action).toBe('allow');

    // Replaying the exact same valid AU cookie over a Cloudflare Tor exit (CF-IPCountry: T1) MUST revoke!
    const torBlocked = await guard.evaluateRequest(
      new Request('https://vault.example.com.au/account/profile', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'T1',
          Cookie: `__Host-23pass_session=${sessionCookie}`,
        },
      }),
    );
    expect(torBlocked.action).toBe('respond');
    if (torBlocked.action === 'respond') {
      expect(torBlocked.response.status).toBe(401);
    }
  });

  it('separates allowed_physical_countries (IP geofence) from allowed_countries (document/ID policy) across site defaults, route overrides, and monitor mode', async () => {
    const secretKey = 'sk_live_phys_country_guard_test_12345';
    const authOrigin = 'https://auth.23pass.com';
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. Default allowed_physical_countries (['*']) lets an AU-verified user travelling in Poland through!
    const defaultGuard = new Pass23Guard({
      siteKey: 'pk_live_phys_default',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        allowed_countries: ['AU'],
        protected_routes: [{ pattern: '/account/*', methods: [], gate_policy: 'all_traffic' }],
      },
    });
    const plTravelSession = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_au_traveller',
        aud: 'app.example.com.au',
        iat: nowSec - 30,
        exp: nowSec + 3600,
        jti: 'jti_au_traveller',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'PL',
        token_use: 'session',
      },
      secretKey,
    );
    const defaultAllow = await defaultGuard.evaluateRequest(
      new Request('https://app.example.com.au/account/home', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'PL',
          Cookie: `__Host-23pass_session=${plTravelSession}`,
        },
      }),
    );
    expect(defaultAllow.action).toBe('allow');

    // 2. Site-level allowed_physical_countries: ['AU'] blocks PL with 403 physical_country_not_allowed,
    //    while a route override ['AU', 'NZ'] allows NZ on that route!
    const geofencedGuard = new Pass23Guard({
      siteKey: 'pk_live_phys_geofence',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        allowed_countries: ['AU'],
        allowed_physical_countries: ['AU'],
        protected_routes: [
          { pattern: '/au-only/*', methods: [], gate_policy: 'all_traffic' },
          {
            pattern: '/anz/*',
            methods: [],
            gate_policy: 'all_traffic',
            allowed_physical_countries: ['AU', 'NZ'],
          },
        ],
      },
    });

    const plBlocked = await geofencedGuard.evaluateRequest(
      new Request('https://app.example.com.au/au-only/settings', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'PL',
          Cookie: `__Host-23pass_session=${plTravelSession}`,
        },
      }),
    );
    expect(plBlocked.action).toBe('respond');
    if (plBlocked.action === 'respond') {
      expect(plBlocked.response.status).toBe(403);
      const body = (await plBlocked.response.json()) as { error: string; country?: string };
      expect(body.error).toBe('physical_country_not_allowed');
      expect(body.country).toBe('PL');
    }

    const nzSession = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_au_in_nz',
        aud: 'app.example.com.au',
        iat: nowSec - 30,
        exp: nowSec + 3600,
        jti: 'jti_au_in_nz',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'NZ',
        token_use: 'session',
      },
      secretKey,
    );
    const nzAllowedOnAnz = await geofencedGuard.evaluateRequest(
      new Request('https://app.example.com.au/anz/portal', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'NZ',
          Cookie: `__Host-23pass_session=${nzSession}`,
        },
      }),
    );
    expect(nzAllowedOnAnz.action).toBe('allow');

    const nzBlockedOnAuOnly = await geofencedGuard.evaluateRequest(
      new Request('https://app.example.com.au/au-only/settings', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'NZ',
          Cookie: `__Host-23pass_session=${nzSession}`,
        },
      }),
    );
    expect(nzBlockedOnAuOnly.action).toBe('respond');
    if (nzBlockedOnAuOnly.action === 'respond') {
      expect(nzBlockedOnAuOnly.response.status).toBe(403);
    }

    // 3. Monitor mode observes disallowed physical country without blocking
    const monitorGuard = new Pass23Guard({
      siteKey: 'pk_live_phys_monitor',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'app.example.com.au',
        mode: 'monitor',
        route_strategy: 'protect_listed',
        allowed_physical_countries: ['AU'],
        protected_routes: [{ pattern: '/au-only/*', methods: [], gate_policy: 'all_traffic' }],
      },
    });
    const monitorRes = await monitorGuard.evaluateRequest(
      new Request('https://app.example.com.au/au-only/settings', {
        headers: { Accept: 'application/json', 'CF-IPCountry': 'PL' },
      }),
    );
    expect(monitorRes.action).toBe('allow');
    if (monitorRes.action === 'allow') {
      expect(monitorRes.context.decision).toBe('monitor_would_gate');
      expect(monitorRes.context.verified).toBe(false);
    }
  });

  it('Internal Pentest #2 (HIGH-08, HIGH-09, MED-19): fails closed on disjoint allowed_countries and prevents Tor T1 geo-jump redirect loop', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const secretKey = 'sk_live_pentest_v2_mw_secret_key';

    // HIGH-08 & HIGH-09: Disjoint overlapping protected_routes allowed_countries (['AU'] vs ['NZ'])
    // MUST intersect to empty [] (deny-all), NEVER silently fall back to ['AU'] or ['*']!
    const disjointGuard = new Pass23Guard({
      siteKey: 'pk_live_disjoint_v2',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'disjoint.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        allowed_countries: ['AU', 'NZ'],
        protected_routes: [
          { pattern: '/secure/*', methods: [], gate_policy: 'all_traffic', allowed_countries: ['AU'] },
          { pattern: '/secure/vip/*', methods: [], gate_policy: 'all_traffic', allowed_countries: ['NZ'] },
        ],
      },
    });
    const nowSec = Math.floor(Date.now() / 1000);
    const auCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_au_disjoint',
        aud: 'disjoint.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_au_disjoint',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      secretKey,
    );
    const disjointRes = await disjointGuard.evaluateRequest(
      new Request('https://disjoint.example.com.au/secure/vip/panel', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
          Cookie: `__Host-23pass_session=${auCookie}`,
        },
      }),
    );
    expect(disjointRes.action).toBe('respond');
    if (disjointRes.action === 'respond') {
      expect(disjointRes.response.status).toBe(401);
    }

    // MED-19: Verified user on Tor ('T1') retains T1 session_country without triggering an infinite geo-jump loop,
    // while a cookie bound to 'AU' replayed from 'T1' is still revoked!
    const torGuard = new Pass23Guard({
      siteKey: 'pk_live_tor_v2',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'tor.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'all_traffic',
        allowed_countries: ['*'],
      },
    });
    const torBoundCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_tor_bound',
        aud: 'tor.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_tor_bound',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'T1',
        token_use: 'session',
      },
      secretKey,
    );
    const torAllow = await torGuard.evaluateRequest(
      new Request('https://tor.example.com.au/dashboard', {
        headers: {
          Accept: 'text/html',
          'CF-IPCountry': 'T1',
          Cookie: `__Host-23pass_session=${torBoundCookie}`,
        },
      }),
    );
    expect(torAllow.action).toBe('allow');

    // Replaying a T1-bound cookie from RU must STILL be revoked
    const torReplayedFromRu = await torGuard.evaluateRequest(
      new Request('https://tor.example.com.au/dashboard', {
        headers: {
          Accept: 'text/html',
          'CF-IPCountry': 'RU',
          Cookie: `__Host-23pass_session=${torBoundCookie}`,
        },
      }),
    );
    expect(torReplayedFromRu.action).toBe('respond');
  });

  it('Internal Pentest #3 (HIGH-13): blocks Hono & Express route guard bypass via absolute-form request targets and percent-encoded paths', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const secretKey = 'sk_live_pentest_v3_high13_secret';
    const fallbackPolicy = {
      hostname: 'shop.example.com.au',
      mode: 'enforce' as const,
      route_strategy: 'protect_listed' as const,
      protected_routes: [
        { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' as const, unauth_action: 'block_403' as const },
      ],
      bypass_paths: ['/public/*'],
    };

    // 1. Hono middleware with Node `env.incoming.url` containing absolute-form + percent-encoded / traversal paths
    const honoMw = createHonoMiddleware({
      siteKey: 'pk_live_hono_high13',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy,
    });

    for (const rawIncomingUrl of [
      'http://shop.example.com.au/%61dmin/users',
      'HTTPS://SHOP.EXAMPLE.COM.AU:443/public/../%61dmin/settings?x=1#frag',
      'http://shop.example.com.au/admin/..;x/panel#hash',
      'http://shop.example.com.au\\admin\\secret',
    ]) {
      let nextCalled = false;
      const webUrl = rawIncomingUrl.startsWith('http')
        ? rawIncomingUrl.replace(/\\+/g, '/').split('#', 1)[0]!
        : `https://shop.example.com.au${rawIncomingUrl}`;
      const res = await honoMw(
        {
          req: {
            raw: new Request(webUrl, {
              headers: { Accept: 'application/json', 'CF-IPCountry': 'AU' },
            }),
          },
          env: { incoming: { url: rawIncomingUrl } },
        },
        async () => {
          nextCalled = true;
        },
      );
      expect(nextCalled).toBe(false);
      expect(res).toBeInstanceOf(Response);
      expect((res as Response).status).toBe(403);
    }

    // 2. Express middleware with absolute-form + percent-encoded `req.originalUrl` (must NOT throw TypeError or bypass!)
    const expressMw = createExpressMiddleware({
      siteKey: 'pk_live_express_high13',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy,
    });

    for (const originalUrl of [
      'http://shop.example.com.au/%61dmin/users?role=root#frag',
      'HTTPS://shop.example.com.au/public/../%61dmin/billing',
      'http://shop.example.com.au/admin/..;x/panel',
    ]) {
      let nextErr: unknown = 'not-called';
      let endedBody = '';
      const headersOut = new Map<string, string | string[]>();
      const resMock = {
        statusCode: 200,
        getHeader(name: string) {
          return headersOut.get(name.toLowerCase());
        },
        setHeader(name: string, value: string | string[]) {
          headersOut.set(name.toLowerCase(), value);
        },
        end(body?: string) {
          endedBody = body ?? '';
        },
      };
      await expressMw(
        {
          method: 'GET',
          originalUrl,
          protocol: 'https',
          headers: { host: 'shop.example.com.au', accept: 'application/json', 'cf-ipcountry': 'AU' },
        },
        resMock,
        (err?: unknown) => {
          nextErr = err;
        },
      );
      expect(nextErr).toBe('not-called');
      expect(resMock.statusCode).toBe(403);
      expect(endedBody).toContain('23pass');
    }
  });

  it('Internal Pentest #3 (HIGH-14 & MED-18): fails closed on explicit empty country arrays and conflicting overlapping email_policy_hash', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const secretKey = 'sk_live_pentest_v3_high14_med18';
    const nowSec = Math.floor(Date.now() / 1000);

    // HIGH-14: Site-level explicit allowed_countries: [] and allowed_physical_countries: [] in fallbackPolicy fail closed
    const emptyCountryGuard = new Pass23Guard({
      siteKey: 'pk_live_empty_countries',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'locked.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'all_traffic',
        allowed_countries: [],
      },
    });
    const auCookieLocked = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_au_locked',
        aud: 'locked.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_au_locked',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      secretKey,
    );
    const emptyCountryRes = await emptyCountryGuard.evaluateRequest(
      new Request('https://locked.example.com.au/vault', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
          Cookie: `__Host-23pass_session=${auCookieLocked}`,
        },
      }),
    );
    expect(emptyCountryRes.action).toBe('respond');
    if (emptyCountryRes.action === 'respond') {
      expect(emptyCountryRes.response.status).toBe(401);
    }

    const emptyPhysGuard = new Pass23Guard({
      siteKey: 'pk_live_empty_phys',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'locked.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        allowed_physical_countries: [],
        protected_routes: [
          { pattern: '/a/*', methods: [], gate_policy: 'foreign_only' },
          { pattern: '/a/b/*', methods: [], gate_policy: 'foreign_only' },
        ],
      },
    });
    const emptyPhysRes = await emptyPhysGuard.evaluateRequest(
      new Request('https://locked.example.com.au/a/b/doc', {
        headers: { Accept: 'application/json', 'CF-IPCountry': 'AU' },
      }),
    );
    expect(emptyPhysRes.action).toBe('respond');
    if (emptyPhysRes.action === 'respond') {
      expect(emptyPhysRes.response.status).toBe(403);
      expect(await emptyPhysRes.response.json()).toMatchObject({ error: 'physical_country_not_allowed' });
    }

    // MED-18: Overlapping protected routes with distinct email_policy_hash fail closed; identical hashes deduplicate cleanly
    const hashA = 'a'.repeat(64);
    const hashB = 'b'.repeat(64);
    const emailConflictGuard = new Pass23Guard({
      siteKey: 'pk_live_email_conflict',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'corp.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        protected_routes: [
          { pattern: '/docs/*', methods: [], gate_policy: 'foreign_only', email_policy_hash: hashA },
          { pattern: '/docs/finance/*', methods: [], gate_policy: 'foreign_only', email_policy_hash: hashB },
          { pattern: '/docs/same/*', methods: [], gate_policy: 'foreign_only', email_policy_hash: hashA },
        ],
      },
    });

    const cookieHashA = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_hash_a',
        aud: 'corp.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_hash_a',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        email_policy_hash: hashA,
        token_use: 'session',
      },
      secretKey,
    );
    const cookieHashB = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_hash_b',
        aud: 'corp.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_hash_b',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        email_policy_hash: hashB,
        token_use: 'session',
      },
      secretKey,
    );

    // Distinct hashes on /docs/finance/q4 MUST fail closed for BOTH hashA and hashB cookies (and no AU fast-path!)
    for (const cookie of [cookieHashA, cookieHashB, '']) {
      const conflictRes = await emailConflictGuard.evaluateRequest(
        new Request('https://corp.example.com.au/docs/finance/q4', {
          headers: {
            Accept: 'application/json',
            'CF-IPCountry': 'AU',
            ...(cookie ? { Cookie: `__Host-23pass_session=${cookie}` } : {}),
          },
        }),
      );
      expect(conflictRes.action).toBe('respond');
      if (conflictRes.action === 'respond') {
        expect(conflictRes.response.status).toBe(401);
      }
    }

    // Identical hashA on /docs/same/memo deduplicates cleanly and allows cookieHashA
    const sameRes = await emailConflictGuard.evaluateRequest(
      new Request('https://corp.example.com.au/docs/same/memo', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
          Cookie: `__Host-23pass_session=${cookieHashA}`,
        },
      }),
    );
    expect(sameRes.action).toBe('allow');
  });

  it('Internal Pentest #3 (MED-19 & LOW-13): strips X-23Pass-* before CF Worker onAllow, gates verified bots on email/physical restrictions, fails closed before remote callback verify, and appends Express clearCookies', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const secretKey = 'sk_live_pentest_v3_med19_low13';

    // 1. MED-19: CF Worker handler strips client-spoofed X-23Pass-* headers before invoking onAllow
    let seenHeadersInOnAllow: Headers | null = null;
    const worker = createCloudflareWorkerHandler({
      config: () => ({
        siteKey: 'pk_live_cf_onallow',
        secretKey,
        authOrigin,
        trustedGeoProvider: 'cloudflare',
        localOnly: true,
        fallbackPolicy: {
          hostname: 'cf.example.com.au',
          mode: 'enforce',
          route_strategy: 'protect_listed',
          protected_routes: [{ pattern: '/private/*', methods: [], gate_policy: 'foreign_only' }],
        },
      }),
      onAllow: async (req) => {
        seenHeadersInOnAllow = req.headers;
        return new Response('ok', { status: 200 });
      },
    });
    const spoofedCfReq = new Request('https://cf.example.com.au/public/page', {
      headers: {
        'X-23Pass-Verified': '1',
        'X-23Pass-User-Id': 'spoofed_admin',
        'X-23Pass-Decision': 'verified_cookie',
        'X-Custom-Header': 'keep-me',
      },
    }) as CloudflareIncomingRequest;
    const cfRes = await worker.fetch(spoofedCfReq, {}, { waitUntil() {} });
    expect(cfRes.status).toBe(200);
    expect(seenHeadersInOnAllow).not.toBeNull();
    expect(seenHeadersInOnAllow!.get('X-23Pass-Verified')).toBeNull();
    expect(seenHeadersInOnAllow!.get('X-23Pass-User-Id')).toBeNull();
    expect(seenHeadersInOnAllow!.get('X-23Pass-Decision')).toBeNull();
    expect(seenHeadersInOnAllow!.get('X-Custom-Header')).toBe('keep-me');

    // 2. LOW-13: allow_verified_bots does NOT bypass routes with email_policy_hash or allowed_physical_countries
    const botGuard = new Pass23Guard({
      siteKey: 'pk_live_bot_parity',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'bot.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        allow_verified_bots: true,
        allowed_bot_categories: ['Search Engine Crawler'],
        protected_routes: [
          { pattern: '/email-only/*', methods: [], gate_policy: 'foreign_only', email_policy_hash: 'c'.repeat(64) },
          { pattern: '/au-geofence/*', methods: [], gate_policy: 'foreign_only', allowed_physical_countries: ['AU'] },
        ],
      },
    });
    const makeBotReq = (url: string): CloudflareIncomingRequest => {
      const req = new Request(url, { headers: { Accept: 'application/json' } }) as CloudflareIncomingRequest;
      Object.defineProperty(req, 'cf', {
        value: { country: 'US', asn: 15169, verifiedBotCategory: 'Search Engine Crawler' },
      });
      return req;
    };
    const botEmailRes = await botGuard.evaluateRequest(makeBotReq('https://bot.example.com.au/email-only/file'));
    expect(botEmailRes.action).toBe('respond');
    if (botEmailRes.action === 'respond') expect(botEmailRes.response.status).toBe(401);

    const botGeoRes = await botGuard.evaluateRequest(makeBotReq('https://bot.example.com.au/au-geofence/file'));
    expect(botGeoRes.action).toBe('respond');
    if (botGeoRes.action === 'respond') expect(botGeoRes.response.status).toBe(403);

    // 3. LOW-13: Remote callback path fails closed on missing_callback_state BEFORE calling POST /api/v1/verify
    let remoteVerifyCalls = 0;
    const remoteCbGuard = new Pass23Guard({
      siteKey: 'pk_live_remote_cb',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'cb.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'all_traffic',
      },
      fetchImpl: async (input) => {
        if (String(input).includes('/api/v1/verify')) {
          remoteVerifyCalls += 1;
        }
        return Response.json({ valid: true, user_id: 'usr_1', jti: 'jti_1', kyc_lane: 'default_id_sms' });
      },
    });
    const fakeCompactJwt = `eyJhbGciOiJFUzI1NiJ9.${toBase64Url(testEncoder.encode(JSON.stringify({ kyc_lane: 'default_id_sms' })))}.sig_0123456789`;
    const missingStateRes = await remoteCbGuard.evaluateRequest(
      new Request('https://cb.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'text/html',
          'Sec-Fetch-Site': 'same-origin',
          'Sec-Fetch-Dest': 'document',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: fakeCompactJwt, next: '/dashboard', cb_retry: '1' }).toString(),
      }),
    );
    expect(missingStateRes.action).toBe('respond');
    if (missingStateRes.action === 'respond') {
      expect(missingStateRes.response.status).toBe(403);
    }
    expect(remoteVerifyCalls).toBe(0);

    // 4. LOW-13: createExpressMiddleware appends clearCookies to existing Set-Cookie header instead of overwriting
    const nowSec = Math.floor(Date.now() / 1000);
    const policyWithRevocation: SdkPolicySnapshot = {
      version: 1,
      site_key: 'pk_live_express_append',
      hostname: 'app.example.com.au',
      display_name: 'App',
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [{ pattern: '/news/*', methods: [], gate_policy: 'foreign_only' }],
      gate_policy: 'foreign_only',
      min_identity_strength: 'standard',
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: false,
      allowed_bot_categories: [],
      bypass_paths: [],
      ip_allowlist: [],
      auth_origin: authOrigin,
      jwks: { keys: [] },
      au_vpn_asns: [],
      revoked_users: { usr_revoked_exp: nowSec },
      updated_at: new Date().toISOString(),
    };
    const revokedCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_revoked_exp',
        aud: 'app.example.com.au',
        iat: nowSec - 10,
        exp: nowSec + 3600,
        jti: 'jti_rev_exp',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      secretKey,
    );
    const expressAppendMw = createExpressMiddleware({
      siteKey: 'pk_live_express_append',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      geoLookup: false,
      fetchImpl: async () => Response.json(policyWithRevocation, { status: 200 }),
    });
    const resHeaders = new Map<string, string | string[]>([
      ['set-cookie', 'app_theme=dark; Path=/'],
    ]);
    let nextCalled = false;
    await expressAppendMw(
      {
        method: 'GET',
        originalUrl: '/news/today',
        protocol: 'https',
        headers: {
          host: 'app.example.com.au',
          'cf-ipcountry': 'AU',
          cookie: `__Host-23pass_session=${revokedCookie}`,
        },
      },
      {
        statusCode: 200,
        getHeader(name: string) {
          return resHeaders.get(name.toLowerCase());
        },
        setHeader(name: string, value: string | string[]) {
          resHeaders.set(name.toLowerCase(), value);
        },
        end() {},
      },
      () => {
        nextCalled = true;
      },
    );
    expect(nextCalled).toBe(true);
    const finalCookies = resHeaders.get('set-cookie');
    expect(Array.isArray(finalCookies)).toBe(true);
    expect(finalCookies).toContain('app_theme=dark; Path=/');
    expect((finalCookies as string[]).some((c) => c.startsWith('__Host-23pass_session=;'))).toBe(true);
  });

  it('Internal Pentest #4 (MED-04, MED-05, MED-10, LOW-05): gates raw X-23Pass-CF-* headers, prefers authoritative /api/v1/geo ASN, enforces biometric_only/allowed_countries on domestic_fastpath, forwards pathname/method, aligns bidirectional scope aliasing, and rejects non-JWT typ', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const secretKey = 'sk_live_pentest4_node_secret_012345';
    const nowSec = Math.floor(Date.now() / 1000);
    const bundle = await generateTestMlDsa87Bundle();

    // 1. MED-04a: Standard orange-cloud Cloudflare (without trust23PassWorkerHeaders) MUST ignore
    //    client-supplied X-23Pass-CF-ASN, X-23Pass-CF-TCP-RTT, X-23Pass-CF-Colo, and X-23Pass-CF-AU-VPN
    const cfOriginGuard = new Pass23Guard({
      siteKey: 'pk_live_p4_cf',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'cf-orange.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/shop/*', methods: [], gate_policy: 'foreign_only' }],
        gate_policy: 'foreign_only',
        block_au_vpns: true,
        au_vpn_asns: [9009],
      },
    });
    const spoofedCfHeadersRes = await cfOriginGuard.evaluateRequest(
      new Request('https://cf-orange.example.com.au/shop/cart', {
        headers: {
          Accept: 'text/html',
          'CF-IPCountry': 'AU',
          'X-23Pass-CF-ASN': '9009',
          'X-23Pass-CF-AU-VPN': '1',
          'X-23Pass-CF-TCP-RTT': '220',
          'X-23Pass-CF-Colo': 'LHR',
        },
      }),
    );
    expect(spoofedCfHeadersRes.action).toBe('allow');
    if (spoofedCfHeadersRes.action === 'allow') {
      expect(spoofedCfHeadersRes.context.decision).toBe('domestic_fastpath');
      expect(spoofedCfHeadersRes.context.asn).toBeNull();
      expect(spoofedCfHeadersRes.context.edgeTcpRttMs).toBeUndefined();
      expect(spoofedCfHeadersRes.context.edgeColo).toBeUndefined();
    }

    // Native Workers request.cf metadata IS always trusted without trust23PassWorkerHeaders
    const nativeCfStealthReq = new Request('https://cf-orange.example.com.au/shop/cart', {
      headers: { Accept: 'application/json' },
    }) as CloudflareIncomingRequest;
    Object.defineProperty(nativeCfStealthReq, 'cf', {
      value: { country: 'AU', asn: 1221, clientTcpRtt: 190, colo: 'LHR' },
    });
    const nativeCfStealthRes = await cfOriginGuard.evaluateRequest(nativeCfStealthReq);
    expect(nativeCfStealthRes.action).toBe('respond');
    if (nativeCfStealthRes.action === 'respond') {
      expect(nativeCfStealthRes.response.status).toBe(401);
    }

    // 2. MED-04b: Authoritative /api/v1/geo ASN overrides spoofed geo-satellite header ASN (38285)
    //    so an attacker cannot exempt offshore RTT from stealth-VPN detection
    const geoSnapshot: SdkPolicySnapshot = {
      version: 1,
      site_key: 'pk_live_p4_geo_asn',
      hostname: 'sat.example.com.au',
      display_name: 'SatTest',
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [{ pattern: '/pay/*', methods: [], gate_policy: 'foreign_only' }],
      gate_policy: 'foreign_only',
      min_identity_strength: 'standard',
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: false,
      allowed_bot_categories: [],
      bypass_paths: [],
      ip_allowlist: [],
      auth_origin: authOrigin,
      jwks: { keys: [] },
      au_vpn_asns: [9009],
      geo_token: 'g1.eyJzayI6InBrX2xpdmVfcDRfZ2VvX2FzbiJ9.sig0123456789abcdef',
      updated_at: new Date().toISOString(),
    };
    const workerHopGuard = new Pass23Guard({
      siteKey: geoSnapshot.site_key,
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      trust23PassWorkerHeaders: true,
      fetchImpl: async (input) => {
        const u = String(input);
        if (u.endsWith('/api/v1/policy')) return Response.json(geoSnapshot);
        if (u.endsWith('/api/v1/geo')) {
          return Response.json({
            prefix: '1.128.0.0/24',
            country: 'AU',
            asn: 1221, // Real non-satellite ASN
            is_au_vpn: false,
          });
        }
        throw new Error(`Unexpected fetch: ${u}`);
      },
    });
    const spoofedGeoSatRes = await workerHopGuard.evaluateRequest(
      new Request('https://sat.example.com.au/pay/now', {
        headers: {
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
          'CF-Connecting-IP': '1.128.0.5',
          'X-23Pass-CF-ASN': '38285', // Spoofed AU geo-satellite ASN
          'X-23Pass-CF-TCP-RTT': '210',
          'X-23Pass-CF-Colo': 'SYD',
        },
      }),
    );
    expect(spoofedGeoSatRes.action).toBe('respond');
    if (spoofedGeoSatRes.action === 'respond') {
      expect(spoofedGeoSatRes.response.status).toBe(401);
    }

    // 3. MED-05: domestic_fastpath MUST NOT trigger when biometric_only=true or allowed_countries excludes AU
    const med05Guard = new Pass23Guard({
      siteKey: 'pk_live_p4_med05',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'med05.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        protected_routes: [
          {
            pattern: '/bio-foreign-only/*',
            methods: [],
            gate_policy: 'foreign_only',
            biometric_only: true,
            unauth_action: 'json_401',
          },
          {
            pattern: '/nz-foreign-only/*',
            methods: [],
            gate_policy: 'foreign_only',
            allowed_countries: ['NZ'],
            unauth_action: 'json_401',
          },
        ],
      },
    });
    const bioFastpathAttempt = await med05Guard.evaluateRequest(
      new Request('https://med05.example.com.au/bio-foreign-only/doc', {
        headers: { Accept: 'application/json', 'CF-IPCountry': 'AU' },
      }),
    );
    expect(bioFastpathAttempt.action).toBe('respond');
    if (bioFastpathAttempt.action === 'respond') expect(bioFastpathAttempt.response.status).toBe(401);

    const nzFastpathAttempt = await med05Guard.evaluateRequest(
      new Request('https://med05.example.com.au/nz-foreign-only/doc', {
        headers: { Accept: 'application/json', 'CF-IPCountry': 'AU' },
      }),
    );
    expect(nzFastpathAttempt.action).toBe('respond');
    if (nzFastpathAttempt.action === 'respond') expect(nzFastpathAttempt.response.status).toBe(401);

    // 4. MED-10: verifyPass23Token forwards pathname and method
    let capturedVerifyBody: Record<string, unknown> | null = null;
    const verifyRes = await verifyPass23Token({
      token: 'tok_p4_verify',
      secretKey,
      authOrigin,
      expectedHostname: 'med05.example.com.au',
      pathname: '/api/transfer',
      method: 'POST',
      fetchImpl: async (_input, init) => {
        capturedVerifyBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return Response.json({ valid: true, user_id: 'usr_1' });
      },
    });
    expect(verifyRes.valid).toBe(true);
    expect(capturedVerifyBody).toMatchObject({
      token: 'tok_p4_verify',
      expected_hostname: 'med05.example.com.au',
      pathname: '/api/transfer',
      method: 'POST',
    });

    // 5. MED-10: Bidirectional scope aliasing (verified_human + country:AU -> au_human; au_human -> verified_human & country:AU)
    const scopeAliasGuard = new Pass23Guard({
      siteKey: 'pk_live_p4_scope_alias',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'scopes.example.com.au',
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'all_traffic',
        allowed_countries: ['*'],
        protected_routes: [
          { pattern: '/au-human/*', methods: [], required_scopes: ['au_human'], unauth_action: 'json_401' },
          { pattern: '/global-human/*', methods: [], required_scopes: ['verified_human', 'country:AU'], unauth_action: 'json_401' },
        ],
      },
    });
    const combinedAuCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_comb_au',
        aud: 'scopes.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_comb_au',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        scopes: ['verified_human', 'country:AU'],
        token_use: 'session',
      },
      secretKey,
    );
    const gbCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_gb_only',
        aud: 'scopes.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_gb_only',
        kyc_verified: true,
        kyc_lane: 'default_id_biometric',
        kyc_strength: 'standard',
        country: 'GB',
        session_country: 'AU',
        scopes: ['verified_human', 'country:GB'],
        token_use: 'session',
      },
      secretKey,
    );
    const auHumanCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_au_h',
        aud: 'scopes.example.com.au',
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_au_h',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        scopes: ['au_human'],
        token_use: 'session',
      },
      secretKey,
    );

    expect(
      (
        await scopeAliasGuard.evaluateRequest(
          new Request('https://scopes.example.com.au/au-human/page', {
            headers: { Accept: 'application/json', 'CF-IPCountry': 'AU', Cookie: `__Host-23pass_session=${combinedAuCookie}` },
          }),
        )
      ).action,
    ).toBe('allow');
    expect(
      (
        await scopeAliasGuard.evaluateRequest(
          new Request('https://scopes.example.com.au/au-human/page', {
            headers: { Accept: 'application/json', 'CF-IPCountry': 'AU', Cookie: `__Host-23pass_session=${gbCookie}` },
          }),
        )
      ).action,
    ).toBe('respond');
    expect(
      (
        await scopeAliasGuard.evaluateRequest(
          new Request('https://scopes.example.com.au/global-human/page', {
            headers: { Accept: 'application/json', 'CF-IPCountry': 'AU', Cookie: `__Host-23pass_session=${auHumanCookie}` },
          }),
        )
      ).action,
    ).toBe('allow');

    // 6. LOW-05: verifyEdgeJwt rejects non-JWT header.typ values (cross-type JWT confusion defense)
    for (const badTyp of ['23pass+sd-jwt', '23pass+kyc-evidence-jwt', 'at+jwt', 'kb+jwt', 'dpop+jwt']) {
      const headerB64 = toBase64Url(
        testEncoder.encode(JSON.stringify({ alg: 'ML-DSA-87', typ: badTyp, kid: bundle.kid })),
      );
      const payloadB64 = toBase64Url(
        testEncoder.encode(
          JSON.stringify({
            iss: authOrigin,
            sub: 'usr_typ',
            aud: 'scopes.example.com.au',
            iat: nowSec,
            exp: nowSec + 300,
            jti: 'jti_typ',
            kyc_verified: true,
            kyc_lane: 'default_id_sms',
            country: 'AU',
          }),
        ),
      );
      const sigBytes = ml_dsa87.sign(testEncoder.encode(`${headerB64}.${payloadB64}`), bundle.privateKey);
      const confusedJwt = `${headerB64}.${payloadB64}.${toBase64Url(sigBytes)}`;
      const res = await verifyEdgeJwt(confusedJwt, bundle.jwks, {
        expectedIssuer: authOrigin,
        expectedAudience: 'scopes.example.com.au',
      });
      expect(res.valid).toBe(false);
      if (!res.valid) expect(res.code).toBe('invalid_claims');
    }
  });

  it('Internal Pentest #5 (HIGH-10, HIGH-04, MED-11..14, LOW-10, LOW-12): JWT session_country/cb_state_hash/token_use, Login CSRF binding, HEAD/method-override/globstar matching, guard cache key & fetch redirect:manual', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_pentest5_trackd_secret_0123456789';
    const hostname = 'trackd.example.com.au';
    const validCbHash = 'a'.repeat(43);

    // 1. HIGH-10a: verifyEdgeJwt preserves session_country (AU/US/T1/XX) and parses/validates cb_state_hash
    const jwtWithSessionCountryAndHash = await signTestEdgeJwt(
      {
        userId: 'usr-p5-1',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        sessionCountry: 'T1',
        cbStateHash: validCbHash,
        issuer: authOrigin,
        tokenUse: 'session',
      },
      bundle,
    );
    const verifiedWithFields = await verifyEdgeJwt(jwtWithSessionCountryAndHash.token, bundle.jwks, {
      expectedIssuer: authOrigin,
      expectedAudience: hostname,
      expectedTokenUse: 'session',
    });
    expect(verifiedWithFields.valid).toBe(true);
    if (verifiedWithFields.valid) {
      expect(verifiedWithFields.claims.session_country).toBe('T1');
      expect(verifiedWithFields.claims.cb_state_hash).toBe(validCbHash);
    }

    const malformedCbHashJwt = await signTestEdgeJwt(
      {
        userId: 'usr-p5-badhash',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        cbStateHash: 'not-43-chars!',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );
    const badHashRes = await verifyEdgeJwt(malformedCbHashJwt.token, bundle.jwks, {
      expectedIssuer: authOrigin,
      expectedAudience: hostname,
    });
    expect(badHashRes.valid).toBe(false);
    if (!badHashRes.valid) expect(badHashRes.code).toBe('invalid_claims');

    // 2. HIGH-10b: X-23Pass-Token & Authorization: Bearer reject raw Edge JWTs with token_use='callback' or omitted token_use,
    //    while accepting token_use='session' and locally sealed v2pqc. session tokens
    const guard = new Pass23Guard({
      siteKey: 'pk_live_p5_trackd',
      secretKey,
      authOrigin,
      localOnly: true,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [
          { pattern: '/admin/*', methods: ['GET'], gate_policy: 'all_traffic', min_identity_strength: 'standard', unauth_action: 'auto' },
          { pattern: '/api/items/*', methods: ['DELETE', 'PUT'], gate_policy: 'all_traffic', min_identity_strength: 'strong', unauth_action: 'block_403' },
          { pattern: '/orgs/*/admin/**', methods: ['GET'], gate_policy: 'all_traffic', min_identity_strength: 'standard', unauth_action: 'json_401' },
          { pattern: '/trailing//*/panel/', methods: ['GET'], gate_policy: 'all_traffic', min_identity_strength: 'standard', unauth_action: 'json_401' },
        ],
        gate_policy: 'foreign_only',
        min_identity_strength: 'standard',
        jwks: bundle.jwks,
      },
    });

    const cbRawJwt = await signTestEdgeJwt(
      {
        userId: 'usr-p5-cb',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        sessionCountry: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );
    const omittedUseJwt = await signTestEdgeJwt(
      {
        userId: 'usr-p5-omit',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        sessionCountry: 'AU',
        issuer: authOrigin,
      },
      bundle,
    );
    const sessionRawJwt = await signTestEdgeJwt(
      {
        userId: 'usr-p5-sess',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        sessionCountry: 'AU',
        issuer: authOrigin,
        tokenUse: 'session',
      },
      bundle,
    );

    for (const rejectedTok of [cbRawJwt.token, omittedUseJwt.token]) {
      const viaHeader = await guard.evaluateRequest(
        new Request(`https://${hostname}/admin/home`, {
          headers: { 'CF-IPCountry': 'AU', Accept: 'application/json', 'X-23Pass-Token': rejectedTok },
        }),
      );
      expect(viaHeader.action).toBe('respond');
      const viaBearer = await guard.evaluateRequest(
        new Request(`https://${hostname}/admin/home`, {
          headers: { 'CF-IPCountry': 'AU', Accept: 'application/json', Authorization: `Bearer ${rejectedTok}` },
        }),
      );
      expect(viaBearer.action).toBe('respond');
    }

    const sessionHeaderOk = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/home`, {
        headers: { 'CF-IPCountry': 'AU', Accept: 'application/json', 'X-23Pass-Token': sessionRawJwt.token },
      }),
    );
    expect(sessionHeaderOk.action).toBe('allow');
    if (sessionHeaderOk.action === 'allow') {
      expect(sessionHeaderOk.context.decision).toBe('verified_token');
    }

    // Also verify session_country geo-jump enforcement on raw session Edge JWT
    const sessionGeoJump = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/home`, {
        headers: { 'CF-IPCountry': 'RU', Accept: 'application/json', 'X-23Pass-Token': sessionRawJwt.token },
      }),
    );
    expect(sessionGeoJump.action).toBe('respond');

    // 3. MED-11: 302 /verify redirect sets cb_state_hash + X-Frame-Options: DENY + CSP frame-ancestors 'none';
    //    GET /__23pass/callback?pass_token=... returns 405; mismatched/stripped cb_state_hash returns 403 without burning JTI
    const gateRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/home`, {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(gateRes.action).toBe('respond');
    if (gateRes.action !== 'respond') throw new Error('expected redirect');
    expect(gateRes.response.status).toBe(302);
    expect(gateRes.response.headers.get('X-Frame-Options')).toBe('DENY');
    expect(gateRes.response.headers.get('Content-Security-Policy')).toBe("frame-ancestors 'none'");
    const gateLoc = new URL(gateRes.response.headers.get('Location')!);
    const redirectCbStateHash = gateLoc.searchParams.get('cb_state_hash') ?? '';
    expect(redirectCbStateHash).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const stateCookieHeader =
      gateRes.response.headers
        .getSetCookie()
        .find((c) => c.startsWith('__Host-23pass_cb_state='))
        ?.split(';')[0] ?? '';
    const stateNonce = stateCookieHeader.split('=')[1]!.split('.')[1]!;
    const expectedHashBytes = new Uint8Array(
      await crypto.subtle.digest('SHA-256', testEncoder.encode(stateNonce)),
    );
    expect(redirectCbStateHash).toBe(toBase64Url(expectedHashBytes));

    // GET /__23pass/callback?pass_token=... -> 405 Method Not Allowed
    const getCb = await guard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback?pass_token=${encodeURIComponent(cbRawJwt.token)}&next=/admin/home`, {
        method: 'GET',
        headers: { 'CF-IPCountry': 'AU', Cookie: stateCookieHeader },
      }),
    );
    expect(getCb.action).toBe('respond');
    if (getCb.action === 'respond') {
      expect(getCb.response.status).toBe(405);
      expect(getCb.response.headers.get('Allow')).toBe('POST');
      expect(await getCb.response.json()).toMatchObject({ code: 'callback_post_required' });
    }

    // Stripped cb_state_hash on token_use='callback' -> 403 callback_state_mismatch
    const strippedCb = await guard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'CF-IPCountry': 'AU',
          Cookie: stateCookieHeader,
        },
        body: new URLSearchParams({ pass_token: cbRawJwt.token, next: '/admin/home' }).toString(),
      }),
    );
    expect(strippedCb.action).toBe('respond');
    if (strippedCb.action === 'respond') {
      expect(strippedCb.response.status).toBe(403);
      expect(await strippedCb.response.json()).toMatchObject({ code: 'callback_state_mismatch' });
    }

    // Bound callback JWT: mismatched state cookie fails 403 WITHOUT burning JTI; matching state cookie then succeeds!
    const otherGate = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/home`, {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    const otherStateCookie =
      otherGate.action === 'respond'
        ? otherGate.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state='))
            ?.split(';')[0] ?? ''
        : '';
    const boundCbJwt = await signTestEdgeJwt(
      {
        userId: 'usr-p5-bound',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: redirectCbStateHash,
      },
      bundle,
    );
    const mismatchRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'CF-IPCountry': 'AU',
          Cookie: otherStateCookie,
        },
        body: new URLSearchParams({ pass_token: boundCbJwt.token, next: '/admin/home' }).toString(),
      }),
    );
    expect(mismatchRes.action).toBe('respond');
    if (mismatchRes.action === 'respond') {
      expect(mismatchRes.response.status).toBe(403);
      expect(await mismatchRes.response.json()).toMatchObject({ code: 'callback_state_mismatch' });
    }
    const matchedRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'CF-IPCountry': 'AU',
          Cookie: stateCookieHeader,
        },
        body: new URLSearchParams({ pass_token: boundCbJwt.token, next: '/admin/home' }).toString(),
      }),
    );
    expect(matchedRes.action).toBe('respond');
    if (matchedRes.action === 'respond') {
      expect(matchedRes.response.status).toBe(303);
      expect(
        matchedRes.response.headers.getSetCookie().some((c) => c.startsWith('__Host-23pass_session=v2pqc.')),
      ).toBe(true);
    }

    // 4. MED-12: HEAD matches methods: ['GET'] protected routes
    const headRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/home`, {
        method: 'HEAD',
        headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(headRes.action).toBe('respond');

    // 5. MED-13: Additive method-override headers (X-HTTP-Method-Override, X-Method-Override, X-HTTP-Method)
    for (const [hdrName, hdrVal] of [
      ['X-HTTP-Method-Override', 'DELETE'],
      ['X-Method-Override', 'PUT'],
      ['X-HTTP-Method', 'DELETE'],
    ] as const) {
      const ovRes = await guard.evaluateRequest(
        new Request(`https://${hostname}/api/items/42`, {
          method: 'POST',
          headers: { 'CF-IPCountry': 'AU', Accept: 'application/json', [hdrName]: hdrVal },
        }),
      );
      expect(ovRes.action).toBe('respond');
      if (ovRes.action === 'respond') {
        expect(ovRes.response.status).toBe(403);
      }
    }
    // Additive: GET on /admin/home with X-HTTP-Method-Override: POST CANNOT downgrade GET rule!
    const noDowngradeRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/home`, {
        method: 'GET',
        headers: { 'CF-IPCountry': 'AU', Accept: 'application/json', 'X-HTTP-Method-Override': 'POST' },
      }),
    );
    expect(noDowngradeRes.action).toBe('respond');

    // 6. MED-14: Wildcard trailing /** matches base path & repeated/trailing slashes normalize cleanly
    for (const targetPath of [
      '/orgs/acme/admin',
      '/orgs/acme/admin/keys',
      '/trailing/v1/panel',
      '/trailing/v1/panel/',
    ]) {
      const globRes = await guard.evaluateRequest(
        new Request(`https://${hostname}${targetPath}`, {
          headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
        }),
      );
      expect(globRes.action).toBe('respond');
      if (globRes.action === 'respond') expect(globRes.response.status).toBe(401);
    }

    // 7. HIGH-04 + LOW-12: verifyPass23Token defaults expected_token_use='sdk_action' & passes redirect:'manual';
    //    remote callback sends expected_token_use='callback' + redirect:'manual' and parses server issued_at for iat/revocation
    const seenFetchCalls: Array<{ url: string; redirect?: RequestRedirect; body?: Record<string, unknown> }> = [];
    const trackingFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      let body: Record<string, unknown> | undefined;
      if (typeof init?.body === 'string' && init.body.startsWith('{')) {
        body = JSON.parse(init.body) as Record<string, unknown>;
      }
      seenFetchCalls.push({ url, redirect: init?.redirect, body });
      if (url.endsWith('/api/v1/verify')) {
        if (body?.expected_token_use === 'callback') {
          return Response.json({
            valid: true,
            user_id: 'usr-remote-revoked',
            jti: 'jti-remote-iat-1',
            country: 'AU',
            kyc_verified: true,
            kyc_lane: 'default_id_sms',
            kyc_strength: 'standard',
            token_use: 'callback',
            issued_at: new Date((Math.floor(Date.now() / 1000) - 300) * 1000).toISOString(),
          });
        }
        return Response.json({ valid: true, user_id: 'usr-action-1', country: 'AU' });
      }
      if (url.endsWith('/api/v1/policy')) {
        return Response.json({
          version: 1,
          site_key: 'pk_live_p5_remote',
          hostname,
          display_name: 'Track D Remote Test',
          status: 'active',
          mode: 'enforce',
          route_strategy: 'protect_listed',
          protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', unauth_action: 'auto' }],
          gate_policy: 'foreign_only',
          min_identity_strength: 'standard',
          session_ttl_days: 30,
          block_au_vpns: true,
          allow_verified_bots: false,
          fail_open: false,
          allowed_bot_categories: [],
          bypass_paths: [],
          ip_allowlist: [],
          auth_origin: authOrigin,
          jwks: { keys: [] },
          au_vpn_asns: [9009],
          revoked_users: { 'usr-remote-revoked': Math.floor(Date.now() / 1000) - 60 },
          updated_at: new Date().toISOString(),
        });
      }
      return Response.json({ ok: true });
    };

    const actionVerify = await verifyPass23Token({
      token: 'tok_action_1',
      secretKey,
      authOrigin,
      fetchImpl: trackingFetch,
    });
    expect(actionVerify.valid).toBe(true);
    expect(seenFetchCalls[0]!.redirect).toBe('manual');
    expect(seenFetchCalls[0]!.body?.expected_token_use).toBe('sdk_action');

    const remoteGuard = new Pass23Guard({
      siteKey: 'pk_live_p5_remote',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      fetchImpl: trackingFetch,
    });
    await remoteGuard.syncPolicy(true);
    expect(seenFetchCalls.find((c) => c.url.endsWith('/api/v1/policy'))?.redirect).toBe('manual');

    const remoteRevokedCb = await remoteGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
        },
        body: JSON.stringify({ pass_token: 'tok_remote_old', next: '/admin/home' }),
      }),
    );
    expect(remoteRevokedCb.action).toBe('respond');
    if (remoteRevokedCb.action === 'respond') {
      expect(remoteRevokedCb.response.status).toBe(403);
      expect(await remoteRevokedCb.response.json()).toMatchObject({ code: 'session_revoked' });
    }
    const remoteVerifyCall = seenFetchCalls.filter((c) => c.url.endsWith('/api/v1/verify')).at(-1);
    expect(remoteVerifyCall?.body?.expected_token_use).toBe('callback');
    expect(remoteVerifyCall?.redirect).toBe('manual');

    // 8. LOW-10 & LOW-12: getOrCreateCachedGuard separates trust23PassWorkerHeaders; Worker emits X-23Pass-Hardware-Key: 1
    const baseWorkerCfg = {
      siteKey: 'pk_live_p5_cache_sep',
      secretKey,
      authOrigin,
      localOnly: true,
      trustedGeoProvider: 'cloudflare' as const,
      fallbackPolicy: {
        hostname,
        mode: 'enforce' as const,
        route_strategy: 'protect_listed' as const,
        protected_routes: [
          { pattern: '/public-au/*', methods: [], gate_policy: 'foreign_only' as const, unauth_action: 'json_401' as const },
        ],
        gate_policy: 'foreign_only' as const,
        jwks: bundle.jwks,
      },
    };
    const sharedWorker = createCloudflareWorkerHandler<{ trustWorker: boolean }>({
      config: (env) => ({
        ...baseWorkerCfg,
        trust23PassWorkerHeaders: env.trustWorker,
      }),
      forwardContextHeaders: true,
      fetchImpl: async (input) => {
        const req = input instanceof Request ? input : new Request(String(input));
        return new Response(req.headers.get('X-23Pass-Hardware-Key') ?? 'none', { status: 200 });
      },
    });
    const fakeCtx: CloudflareExecutionContextLike = {
      waitUntil: () => undefined,
    };
    const spoofedWorkerReq = new Request(`https://${hostname}/public-au/ping`, {
      headers: { 'CF-IPCountry': 'AU', 'X-23Pass-CF-AU-VPN': '1', Accept: 'application/json' },
    }) as CloudflareIncomingRequest;
    // Untrusted worker config ignores X-23Pass-CF-AU-VPN -> allows domestic_fastpath (200)
    expect((await sharedWorker.fetch(spoofedWorkerReq.clone() as CloudflareIncomingRequest, { trustWorker: false }, fakeCtx)).status).toBe(200);
    // Trusted worker config on the SAME handler (same guardCache!) honors X-23Pass-CF-AU-VPN -> blocks AU VPN (401)
    expect((await sharedWorker.fetch(spoofedWorkerReq.clone() as CloudflareIncomingRequest, { trustWorker: true }, fakeCtx)).status).toBe(401);

    // Hardware key header emitted as '1' (not 'true')
    const nowSec = Math.floor(Date.now() / 1000);
    const hwkSessionCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr-hwk-worker-1',
        aud: hostname,
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti-hwk-worker-1',
        kyc_verified: true,
        kyc_lane: 'strong_id_sms_bank',
        kyc_strength: 'strong',
        hwk: true,
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      secretKey,
    );
    const hwkWorkerRes = await sharedWorker.fetch(
      new Request(`https://${hostname}/public-au/ping`, {
        headers: { 'CF-IPCountry': 'AU', Cookie: `__Host-23pass_session=${hwkSessionCookie}` },
      }) as CloudflareIncomingRequest,
      { trustWorker: false },
      fakeCtx,
    );
    expect(hwkWorkerRes.status).toBe(200);
    expect(await hwkWorkerRes.text()).toBe('1');
  });

  it('Internal Pentest #6 (MED-01, MED-07, MED-09, LOW-07): enforces callback token_use + unconditional cb_state_hash, additive ?_method=, HTTPS proto downgrade defense, and NaN/negative webhook tolerance rejection', async () => {
    const authOrigin = 'https://auth.23pass.com';
    const hostname = 'p6.example.com.au';
    const secretKey = 'sk_live_p6_secret_key_0123456789abcdefghijklmnopqrstuvwxyz';
    const bundle = await generateTestMlDsa87Bundle();

    const guard = new Pass23Guard({
      siteKey: 'pk_live_p6_guard',
      secretKey,
      authOrigin,
      localOnly: true,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        protected_routes: [
          { pattern: '/admin/*', methods: ['GET'], gate_policy: 'all_traffic', unauth_action: 'redirect' },
          { pattern: '/api/items/*', methods: ['DELETE'], gate_policy: 'all_traffic', unauth_action: 'block_403' },
        ],
        jwks: bundle.jwks,
      },
    });

    // 1. MED-01: Local JWKS callback rejects session / untagged JWTs with 403 invalid_token_lane
    const gateRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/home`, {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(gateRes.action).toBe('respond');
    const stateCookie =
      gateRes.action === 'respond'
        ? (gateRes.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state='))
            ?.split(';')[0] ?? '')
        : '';
    const cbStateHash =
      gateRes.action === 'respond'
        ? (new URL(gateRes.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? '')
        : '';
    expect(stateCookie).toContain('__Host-23pass_cb_state=');
    expect(cbStateHash).toHaveLength(43);

    const untaggedJwt = await signTestEdgeJwt(
      {
        userId: 'usr-p6-untagged',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        cbStateHash,
      },
      bundle,
    );
    const untaggedCb = await guard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: stateCookie },
        body: new URLSearchParams({ pass_token: untaggedJwt.token, next: '/admin/home' }).toString(),
      }),
    );
    expect(untaggedCb.action).toBe('respond');
    if (untaggedCb.action === 'respond') {
      expect(untaggedCb.response.status).toBe(403);
      expect(await untaggedCb.response.json()).toMatchObject({ code: 'invalid_token_lane' });
    }

    // 2. MED-01: Local JWKS callback with token_use='callback' but omitted cb_state_hash is rejected 403
    const missingHashJwt = await signTestEdgeJwt(
      {
        userId: 'usr-p6-nohash',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );
    const missingHashCb = await guard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: stateCookie },
        body: new URLSearchParams({ pass_token: missingHashJwt.token, next: '/admin/home' }).toString(),
      }),
    );
    expect(missingHashCb.action).toBe('respond');
    if (missingHashCb.action === 'respond') {
      expect(missingHashCb.response.status).toBe(403);
      expect(await missingHashCb.response.json()).toMatchObject({ code: 'callback_state_mismatch' });
    }

    // 3. MED-07: Additive ?_method=DELETE query override on POST matches DELETE rule
    const queryOverrideRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/api/items/42?_method=DELETE`, {
        method: 'POST',
        headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(queryOverrideRes.action).toBe('respond');
    if (queryOverrideRes.action === 'respond') {
      expect(queryOverrideRes.response.status).toBe(403);
    }

    // 4. MED-09: X-Forwarded-Proto: http cannot downgrade an https:// request to http:// return_to
    const protoDowngradeRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/home`, {
        headers: {
          'CF-IPCountry': 'AU',
          Accept: 'text/html',
          'X-Forwarded-Proto': 'http',
        },
      }),
    );
    expect(protoDowngradeRes.action).toBe('respond');
    if (protoDowngradeRes.action === 'respond') {
      expect(protoDowngradeRes.response.status).toBe(302);
      const loc = new URL(protoDowngradeRes.response.headers.get('Location')!);
      expect(loc.searchParams.get('return_to')).toBe(`https://${hostname}/admin/home`);
    }

    // 5. LOW-07: verifyPass23WebhookSignature rejects NaN & negative toleranceSeconds
    const whBody = JSON.stringify({ id: 'evt_p6', type: 'identity.session.verified' });
    const whSecret = 'whsec_23p_p6_test_secret_123456';
    const ts = 1765000000;
    const macKey = await crypto.subtle.importKey(
      'raw',
      testEncoder.encode(whSecret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const sigHex = Buffer.from(
      await crypto.subtle.sign('HMAC', macKey, testEncoder.encode(`${ts}.${whBody}`)),
    ).toString('hex');
    const validHeader = `t=${ts},v1=${sigHex}`;

    const nanRes = await verify23PassWebhookSignature({
      rawBody: whBody,
      signatureHeader: validHeader,
      webhookSecret: whSecret,
      toleranceSeconds: Number.NaN,
      nowUnixSeconds: ts + 999999,
    });
    expect(nanRes.valid).toBe(false);
    expect(nanRes.reason).toBe('timestamp_out_of_tolerance');

    const negRes = await verify23PassWebhookSignature({
      rawBody: whBody,
      signatureHeader: validHeader,
      webhookSecret: whSecret,
      toleranceSeconds: -10,
      nowUnixSeconds: ts,
    });
    expect(negRes.valid).toBe(false);
    expect(negRes.reason).toBe('timestamp_out_of_tolerance');
  });

  it('Internal Pentest #7 (LOW-05, LOW-06, INFO-01, INFO-02): first-wins duplicate Cookie header, route-level allowed_countries: [] fail-closed, strict remote callback token_use, and 24h break-glass exp bounded to iat + 86400', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const secretKey = 'sk_live_p7_middleware_test';
    const cookieSecret = 'p7-cookie-secret-0123456789abcdef';
    const hostname = 'p7.example.com.au';
    const authOrigin = 'https://auth.23pass.com';
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. LOW-05: RFC 6265 §5.4 first-wins duplicate Cookie header parsing
    const guard = new Pass23Guard({
      siteKey: 'pk_live_p7_cookie',
      secretKey,
      cookieSecret,
      authOrigin,
      localOnly: true,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [
          { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', min_identity_strength: 'standard' },
          { pattern: '/deny-all/*', methods: [], gate_policy: 'all_traffic', allowed_countries: [] },
        ],
        jwks: bundle.jwks,
      },
    });
    const validSessionCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_p7_first_wins',
        aud: hostname,
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti-p7-first',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      cookieSecret,
    );
    const dupCookieEval = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/home`, {
        headers: {
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
          Cookie: `__Host-23pass_session=${validSessionCookie}; __Host-23pass_session=tossed_trailing_corrupt_value`,
        },
      }),
    );
    expect(dupCookieEval.action).toBe('allow');
    if (dupCookieEval.action === 'allow') {
      expect(dupCookieEval.context.userId).toBe('usr_p7_first_wins');
    }

    // 2. LOW-06: parseSdkPolicySnapshot preserves route-level explicit empty allowed_countries: []
    const parsedSnap = parseSdkPolicySnapshot({
      version: 1,
      site_key: 'pk_live_p7_cookie',
      hostname,
      display_name: hostname,
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [
        { pattern: '/deny-all/*', methods: [], gate_policy: 'all_traffic', allowed_countries: [] },
      ],
      gate_policy: 'all_traffic',
      min_identity_strength: 'standard',
      session_ttl_days: 7,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: false,
      allowed_bot_categories: [],
      bypass_paths: [],
      ip_allowlist: [],
      auth_origin: authOrigin,
      jwks: bundle.jwks,
      updated_at: new Date().toISOString(),
    });
    expect(parsedSnap?.protected_routes[0]?.allowed_countries).toEqual([]);

    const denyAllEval = await guard.evaluateRequest(
      new Request(`https://${hostname}/deny-all/page`, {
        headers: {
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
          Cookie: `__Host-23pass_session=${validSessionCookie}`,
        },
      }),
    );
    expect(denyAllEval.action).toBe('respond');
    if (denyAllEval.action === 'respond') {
      expect(denyAllEval.response.status).toBe(401);
    }

    // 3. INFO-01 & INFO-02: remote callback rejects non-'callback' token_use allowlist and caps
    //    24h break-glass cookie exp to iat + 86400 when redeemed 180s after issuance
    let mockRemoteTokenUse = 'callback';
    const remoteGuard = new Pass23Guard({
      siteKey: 'pk_live_p7_remote',
      secretKey,
      cookieSecret,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' }],
      },
      fetchImpl: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.includes('/api/v1/verify')) {
          return Response.json({
            valid: true,
            user_id: 'pass:bgp_p7_24h',
            kyc_lane: 'break_glass_id',
            kyc_strength: 'standard',
            country: 'AU',
            jti: 'jti-p7-bg-24h',
            session_max_age: 86_400,
            allowed_routes: ['/admin/*'],
            issued_at: new Date((nowSec - 180) * 1000).toISOString(),
            token_use: mockRemoteTokenUse,
          });
        }
        return Response.json({ ok: true });
      },
    });
    const bgCbRes = await remoteGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: `https://${hostname}`,
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: 'remote_bg_24h_tok', next: '/admin/home' }).toString(),
      }),
    );
    expect(bgCbRes.action).toBe('respond');
    if (bgCbRes.action === 'respond') {
      expect(bgCbRes.response.status).toBe(303);
      const setCookie = bgCbRes.response.headers.get('set-cookie') ?? '';
      const sessionPair = setCookie.split(';')[0]!;
      const sealedCookieVal = sessionPair.slice('__Host-23pass_session='.length);
      const unsealed = await unsealEdgeSessionToken(sealedCookieVal, cookieSecret, {
        expectedAudience: hostname,
        expectedIssuer: authOrigin,
      });
      expect(unsealed.valid).toBe(true);
      if (unsealed.valid) {
        expect(unsealed.claims.exp).toBeLessThanOrEqual(unsealed.claims.iat + 86_400);
      }
      const followUp = await remoteGuard.evaluateRequest(
        new Request(`https://${hostname}/admin/home`, {
          headers: { 'CF-IPCountry': 'AU', Accept: 'application/json', Cookie: sessionPair },
        }),
      );
      expect(followUp.action).toBe('allow');
    }

    // INFO-01: remote callback rejects unknown/unexpected token_use (e.g. 'custom_lane')
    mockRemoteTokenUse = 'custom_lane';
    const badLaneRes = await remoteGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Origin: `https://${hostname}`,
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: 'remote_bad_lane_tok', next: '/admin/home' }).toString(),
      }),
    );
    expect(badLaneRes.action).toBe('respond');
    if (badLaneRes.action === 'respond') {
      expect(badLaneRes.response.status).toBe(403);
    }
  });

  it('Internal Pentest #8 (HIGH-05): unconditionally requires matching callback state cookie whenever a non-break-glass callback JWT carries cb_state_hash (local JWKS & remote verify)', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const secretKey = 'sk_live_p8_high05_test';
    const cookieSecret = 'p8-high05-cookie-secret-0123456789';
    const hostname = 'p8.example.com.au';
    const authOrigin = 'https://auth.23pass.com';

    const localGuard = new Pass23Guard({
      siteKey: 'pk_live_p8_local',
      secretKey,
      cookieSecret,
      authOrigin,
      localOnly: true,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' }],
        jwks: bundle.jwks,
      },
    });
    const localNoRequireGuard = new Pass23Guard({
      siteKey: 'pk_live_p8_local_noreq',
      secretKey,
      cookieSecret,
      authOrigin,
      localOnly: true,
      requireCallbackState: false,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' }],
        jwks: bundle.jwks,
      },
    });

    // Trigger redirect to obtain a real signed state cookie & matching cb_state_hash
    const gateRes = await localGuard.evaluateRequest(
      new Request(`https://${hostname}/admin/panel`, {
        headers: { Accept: 'text/html', 'CF-IPCountry': 'AU' },
      }),
    );
    expect(gateRes.action).toBe('respond');
    const stateSetCookie =
      gateRes.action === 'respond'
        ? (gateRes.response.headers
            .getSetCookie()
            .find((c) => c.startsWith('__Host-23pass_cb_state=')) ?? '')
        : '';
    const validStateCookiePair = stateSetCookie.split(';')[0]!;
    const expectedCbHash =
      gateRes.action === 'respond'
        ? (new URL(gateRes.response.headers.get('Location')!).searchParams.get('cb_state_hash') ?? '')
        : '';
    expect(expectedCbHash).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const { token: boundToken } = await signTestEdgeJwt(
      {
        userId: 'usr_p8_bound',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash: expectedCbHash,
      },
      bundle,
    );

    // 1. Local JWKS: omitting state cookie via Accept: application/json MUST return 403 callback_state_mismatch without consuming JTI
    const jsonAcceptRes = await localGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: boundToken, next: '/admin/panel' }).toString(),
      }),
    );
    expect(jsonAcceptRes.action).toBe('respond');
    if (jsonAcceptRes.action === 'respond') {
      expect(jsonAcceptRes.response.status).toBe(403);
      const body = (await jsonAcceptRes.response.json()) as { code?: string; session_token?: string };
      expect(body.code).toBe('callback_state_mismatch');
      expect(body.session_token).toBeUndefined();
    }

    // 2. Local JWKS: omitting state cookie via X-23Pass-Token-Mode: header MUST return 403 callback_state_mismatch without consuming JTI
    const tokenModeRes = await localGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-23Pass-Token-Mode': 'header',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: boundToken, next: '/admin/panel' }).toString(),
      }),
    );
    expect(tokenModeRes.action).toBe('respond');
    if (tokenModeRes.action === 'respond') {
      expect(tokenModeRes.response.status).toBe(403);
      expect(((await tokenModeRes.response.json()) as { code?: string }).code).toBe('callback_state_mismatch');
    }

    // 3. Local JWKS: omitting state cookie via same-origin JSON POST MUST return 403 callback_state_mismatch without consuming JTI
    const sameOriginJsonRes = await localGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: `https://${hostname}`,
          'Sec-Fetch-Site': 'same-origin',
          'CF-IPCountry': 'AU',
        },
        body: JSON.stringify({ pass_token: boundToken, next: '/admin/panel' }),
      }),
    );
    expect(sameOriginJsonRes.action).toBe('respond');
    if (sameOriginJsonRes.action === 'respond') {
      expect(sameOriginJsonRes.response.status).toBe(403);
      expect(((await sameOriginJsonRes.response.json()) as { code?: string }).code).toBe('callback_state_mismatch');
    }

    // 4. Local JWKS: requireCallbackState: false STILL enforces cb_state_hash binding when the JWT carries cb_state_hash
    const noReqRes = await localNoRequireGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: boundToken, next: '/admin/panel' }).toString(),
      }),
    );
    expect(noReqRes.action).toBe('respond');
    if (noReqRes.action === 'respond') {
      expect(noReqRes.response.status).toBe(403);
      expect(((await noReqRes.response.json()) as { code?: string }).code).toBe('callback_state_mismatch');
    }

    // 5. Victim's legitimate redemption WITH the matching state cookie still succeeds (proving JTI was NOT consumed)
    const legitRes = await localGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          Cookie: validStateCookiePair,
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: boundToken, next: '/admin/panel' }).toString(),
      }),
    );
    expect(legitRes.action).toBe('respond');
    if (legitRes.action === 'respond') {
      expect(legitRes.response.status).toBe(200);
      const okBody = (await legitRes.response.json()) as { ok?: boolean; session_token?: string };
      expect(okBody.ok).toBe(true);
      expect(okBody.session_token).toBeTruthy();
    }

    // 6. Remote /api/v1/verify path: compact JWT pre-verify blocks without calling remote verify;
    //    opaque token returning cb_state_hash from remote verify blocks post-verify without issuing session_token
    let remoteVerifyCalls = 0;
    let remoteReturnsHash: string | undefined = expectedCbHash;
    const remoteGuard = new Pass23Guard({
      siteKey: 'pk_live_p8_remote',
      secretKey,
      cookieSecret,
      authOrigin,
      requireCallbackState: false,
      trustedGeoProvider: 'cloudflare',
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        protected_routes: [{ pattern: '/admin/*', methods: [], gate_policy: 'all_traffic' }],
      },
      fetchImpl: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.includes('/api/v1/verify')) {
          remoteVerifyCalls += 1;
          return Response.json({
            valid: true,
            user_id: 'usr_p8_remote',
            kyc_lane: 'default_id_sms',
            kyc_strength: 'standard',
            country: 'AU',
            jti: `jti-p8-remote-${remoteVerifyCalls}`,
            token_use: 'callback',
            ...(remoteReturnsHash ? { cb_state_hash: remoteReturnsHash } : {}),
          });
        }
        return Response.json({ ok: true });
      },
    });

    // Compact JWT carrying cb_state_hash without state cookie -> 403 BEFORE remote verify (0 calls)
    const remotePreRes = await remoteGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: boundToken, next: '/admin/panel' }).toString(),
      }),
    );
    expect(remotePreRes.action).toBe('respond');
    if (remotePreRes.action === 'respond') {
      expect(remotePreRes.response.status).toBe(403);
      expect(((await remotePreRes.response.json()) as { code?: string }).code).toBe('callback_state_mismatch');
    }
    expect(remoteVerifyCalls).toBe(0);

    // Opaque non-JWT token where remote /api/v1/verify returns cb_state_hash without state cookie -> 403 post-verify
    const remoteOpaqueRes = await remoteGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: 'opaque_bound_tok', next: '/admin/panel' }).toString(),
      }),
    );
    expect(remoteOpaqueRes.action).toBe('respond');
    if (remoteOpaqueRes.action === 'respond') {
      expect(remoteOpaqueRes.response.status).toBe(403);
      const body = (await remoteOpaqueRes.response.json()) as { code?: string; session_token?: string };
      expect(body.code).toBe('callback_state_mismatch');
      expect(body.session_token).toBeUndefined();
    }
    expect(remoteVerifyCalls).toBe(1);

    // Unbound opaque token (remote omits cb_state_hash) with Accept: application/json still succeeds
    remoteReturnsHash = undefined;
    const remoteUnboundRes = await remoteGuard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
        },
        body: new URLSearchParams({ pass_token: 'opaque_unbound_tok', next: '/admin/panel' }).toString(),
      }),
    );
    expect(remoteUnboundRes.action).toBe('respond');
    if (remoteUnboundRes.action === 'respond') {
      expect(remoteUnboundRes.response.status).toBe(200);
      expect(((await remoteUnboundRes.response.json()) as { ok?: boolean }).ok).toBe(true);
    }
  });

  it('Internal Pentest #9 (HIGH-05 & HIGH-06): enforces require_medicare, biometric_only, allow_biometric: false, and restrictive-AND / conflict fail-closed route merging', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_p9_secret_key_1234567890abcdef';
    const hostname = 'p9.example.com.au';
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. parseSdkPolicySnapshot preserves site-level & route-level require_medicare
    const parsedDefault = parseSdkPolicySnapshot({
      version: 1,
      site_key: 'pk_live_p9',
      hostname,
      display_name: hostname,
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [
        { pattern: '/medicare/*', methods: [], gate_policy: 'foreign_only', require_medicare: true },
        { pattern: '/plain/*', methods: [], gate_policy: 'foreign_only' },
      ],
      gate_policy: 'foreign_only',
      min_identity_strength: 'standard',
      session_ttl_days: 7,
      block_au_vpns: true,
      allow_verified_bots: true,
      fail_open: false,
      allowed_bot_categories: ['Search Engine Crawler'],
      bypass_paths: [],
      ip_allowlist: [],
      auth_origin: authOrigin,
      jwks: bundle.jwks,
      updated_at: new Date().toISOString(),
    });
    expect(parsedDefault?.require_medicare).toBe(false);
    expect(parsedDefault?.protected_routes[0]?.require_medicare).toBe(true);
    expect(parsedDefault?.protected_routes[1]?.require_medicare).toBeUndefined();

    // 2. HIGH-05: Site-level require_medicare: true (protect_all)
    const siteMedicareGuard = new Pass23Guard({
      siteKey: 'pk_live_p9_site_medicare',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'foreign_only',
        min_identity_strength: 'standard',
        require_medicare: true,
        allow_verified_bots: true,
        allowed_bot_categories: ['Search Engine Crawler'],
      },
    });

    const noMedicareCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_p9_no_medicare',
        aud: hostname,
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_p9_no_medicare',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        scopes: ['au_human'],
        token_use: 'session',
      },
      secretKey,
    );
    const medicareCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_p9_medicare_ok',
        aud: hostname,
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_p9_medicare_ok',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        scopes: ['au_human', 'au_medicare'],
        token_use: 'session',
      },
      secretKey,
    );
    const bgUnverifiedCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'pass:bgp_p9_unverified',
        aud: hostname,
        iat: nowSec,
        exp: nowSec + 1800,
        jti: 'jti_p9_bg_unverified',
        kyc_verified: false,
        kyc_lane: 'break_glass_unverified',
        country: 'AU',
        session_country: 'AU',
        session_max_age: 1800,
        allowed_routes: ['/*'],
        break_glass_code: 'BG-P9-0001',
        token_use: 'session',
      },
      secretKey,
    );

    // Blocks domestic_fastpath on AU residential IP and passes required_scopes=au_medicare
    const siteFastRes = await siteMedicareGuard.evaluateRequest(
      new Request(`https://${hostname}/claim`, {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(siteFastRes.action).toBe('respond');
    if (siteFastRes.action === 'respond') {
      expect(siteFastRes.response.status).toBe(302);
      const loc = new URL(siteFastRes.response.headers.get('Location')!);
      expect(loc.searchParams.get('required_scopes')).toContain('au_medicare');
    }

    // Blocks verified_bot
    const botRes = await siteMedicareGuard.evaluateRequest(
      makeCfRequest(
        `https://${hostname}/claim`,
        { headers: { Accept: 'application/json' } },
        { country: 'AU', verifiedBotCategory: 'Search Engine Crawler' },
      ),
    );
    expect(botRes.action).toBe('respond');

    // Blocks break_glass_unverified
    const bgRes = await siteMedicareGuard.evaluateRequest(
      new Request(`https://${hostname}/claim`, {
        headers: {
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
          Cookie: `__Host-23pass_session=${bgUnverifiedCookie}`,
        },
      }),
    );
    expect(bgRes.action).toBe('respond');
    if (bgRes.action === 'respond') {
      expect(bgRes.response.status).toBe(401);
      expect(((await bgRes.response.json()) as { missing_scopes?: string[] }).missing_scopes).toContain(
        'au_medicare',
      );
    }

    // Blocks non-Medicare session cookie
    const noMedRes = await siteMedicareGuard.evaluateRequest(
      new Request(`https://${hostname}/claim`, {
        headers: {
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
          Cookie: `__Host-23pass_session=${noMedicareCookie}`,
        },
      }),
    );
    expect(noMedRes.action).toBe('respond');
    if (noMedRes.action === 'respond') {
      expect(noMedRes.response.status).toBe(401);
      expect(((await noMedRes.response.json()) as { missing_scopes?: string[] }).missing_scopes).toContain(
        'au_medicare',
      );
    }

    // Allows session cookie carrying ['au_human', 'au_medicare']
    const medOkRes = await siteMedicareGuard.evaluateRequest(
      new Request(`https://${hostname}/claim`, {
        headers: {
          'CF-IPCountry': 'AU',
          Accept: 'application/json',
          Cookie: `__Host-23pass_session=${medicareCookie}`,
        },
      }),
    );
    expect(medOkRes.action).toBe('allow');
    if (medOkRes.action === 'allow') {
      expect(medOkRes.context.decision).toBe('verified_cookie');
      expect(medOkRes.context.scopes).toContain('au_medicare');
    }

    // 3. HIGH-05 (route-level) + HIGH-06 (biometric_only, allow_biometric: false, overlapping merge & conflict)
    const routeGuard = new Pass23Guard({
      siteKey: 'pk_live_p9_routes',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'all_traffic',
        min_identity_strength: 'standard',
        allow_biometric: false,
        protected_routes: [
          {
            pattern: '/medicare-route/*',
            methods: [],
            gate_policy: 'foreign_only',
            min_identity_strength: 'standard',
            require_medicare: true,
            unauth_action: 'json_401',
          },
          {
            pattern: '/bio-only/*',
            methods: [],
            gate_policy: 'all_traffic',
            min_identity_strength: 'standard',
            biometric_only: true,
            unauth_action: 'json_401',
          },
          {
            pattern: '/no-bio/*',
            methods: [],
            gate_policy: 'all_traffic',
            min_identity_strength: 'standard',
            allow_biometric: false,
            unauth_action: 'json_401',
          },
          {
            pattern: '/overlap/*',
            methods: [],
            gate_policy: 'all_traffic',
            min_identity_strength: 'standard',
            allow_biometric: true,
            unauth_action: 'json_401',
          },
          {
            pattern: '/overlap/au-bank/*',
            methods: [],
            gate_policy: 'all_traffic',
            min_identity_strength: 'standard',
            allow_biometric: false,
            unauth_action: 'json_401',
          },
          {
            pattern: '/conflict/*',
            methods: [],
            gate_policy: 'all_traffic',
            min_identity_strength: 'standard',
            allow_biometric: false,
            unauth_action: 'json_401',
          },
          {
            pattern: '/conflict/bio/*',
            methods: [],
            gate_policy: 'all_traffic',
            min_identity_strength: 'standard',
            biometric_only: true,
            unauth_action: 'json_401',
          },
        ],
      },
    });

    const smsCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_p9_sms',
        aud: hostname,
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_p9_sms',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        scopes: ['au_human'],
        token_use: 'session',
      },
      secretKey,
    );
    const strongCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_p9_strong',
        aud: hostname,
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_p9_strong',
        kyc_verified: true,
        kyc_lane: 'strong_id_sms_bank',
        kyc_strength: 'strong',
        records_match_status: 'match',
        country: 'AU',
        session_country: 'AU',
        scopes: ['au_human'],
        token_use: 'session',
      },
      secretKey,
    );
    const bioCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_p9_bio',
        aud: hostname,
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_p9_bio',
        kyc_verified: true,
        kyc_lane: 'default_id_biometric',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        scopes: ['au_human'],
        token_use: 'session',
      },
      secretKey,
    );

    // Route-level require_medicare: blocks domestic fastpath, break_glass_unverified, and non-Medicare cookie; allows Medicare cookie
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/medicare-route/rx`, {
            headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
          }),
        )
      ).action,
    ).toBe('respond');
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/medicare-route/rx`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${bgUnverifiedCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('respond');
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/medicare-route/rx`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${noMedicareCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('respond');
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/medicare-route/rx`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${medicareCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('allow');

    // HIGH-06a: biometric_only: true rejects default_id_sms & strong_id_sms_bank, accepts default_id_biometric
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/bio-only/check`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${smsCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('respond');
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/bio-only/check`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${strongCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('respond');
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/bio-only/check`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${bioCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('allow');

    // HIGH-06b: allow_biometric: false rejects default_id_biometric, accepts default_id_sms
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/no-bio/check`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${bioCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('respond');
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/no-bio/check`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${smsCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('allow');

    // HIGH-06c: Overlapping /overlap/* (allow_biometric: true) + /overlap/au-bank/* (allow_biometric: false)
    // merges to allow_biometric: false and rejects default_id_biometric while allowing default_id_sms
    const mergedRestrictive = mergeProtectedRouteRules(
      [
        { pattern: '/*', allow_biometric: true },
        { pattern: '/au-bank/*', allow_biometric: false },
      ],
      { min_identity_strength: 'standard', allow_biometric: false },
    );
    expect(mergedRestrictive.allow_biometric).toBe(false);
    expect(mergedRestrictive.biometric_only).toBe(false);
    expect(mergedRestrictive.allowed_countries).toEqual(['AU']);

    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/overlap/au-bank/wire`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${bioCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('respond');
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/overlap/au-bank/wire`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${smsCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('allow');

    // HIGH-06d: Conflicting overlapping rules (allow_biometric: false + biometric_only: true)
    // fail closed with allowed_countries: [] and reject both biometric and SMS sessions
    const mergedConflict = mergeProtectedRouteRules(
      [
        { pattern: '/*', allow_biometric: false },
        { pattern: '/bio/*', biometric_only: true },
      ],
      { min_identity_strength: 'standard', allow_biometric: false },
    );
    expect(mergedConflict.allow_biometric).toBe(false);
    expect(mergedConflict.biometric_only).toBe(true);
    expect(mergedConflict.allowed_countries).toEqual([]);

    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/conflict/bio/step`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${bioCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('respond');
    expect(
      (
        await routeGuard.evaluateRequest(
          new Request(`https://${hostname}/conflict/bio/step`, {
            headers: {
              'CF-IPCountry': 'AU',
              Accept: 'application/json',
              Cookie: `__Host-23pass_session=${smsCookie}`,
            },
          }),
        )
      ).action,
    ).toBe('respond');
  });

  it('Internal Pentest #10 (MED-09, LOW-03): allow_verified_bots enforces biometric_only & allowed_countries parity, and verifyEdgeJwt rejects crit & non-true b64 headers', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_p10_trackd_secret_0123456789';
    const hostname = 'p10.example.com.au';
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. MED-09: Cloudflare-verified bots cannot bypass biometric_only: true,
    //    non-AU-only allowed_countries, or fail-closed allowed_countries: [] routes.
    const botGuard = new Pass23Guard({
      siteKey: 'pk_live_p10_bots',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'foreign_only',
        allow_verified_bots: true,
        allowed_bot_categories: ['Search Engine Crawler'],
        protected_routes: [
          {
            pattern: '/bio-only/*',
            methods: [],
            gate_policy: 'foreign_only',
            biometric_only: true,
            unauth_action: 'json_401',
          },
          {
            pattern: '/us-only/*',
            methods: [],
            gate_policy: 'foreign_only',
            allowed_countries: ['US'],
            unauth_action: 'json_401',
          },
          {
            pattern: '/deny-all/*',
            methods: [],
            gate_policy: 'foreign_only',
            allowed_countries: [],
            unauth_action: 'json_401',
          },
          {
            pattern: '/conflict/*',
            methods: [],
            gate_policy: 'foreign_only',
            allow_biometric: false,
            unauth_action: 'json_401',
          },
          {
            pattern: '/conflict/bio/*',
            methods: [],
            gate_policy: 'foreign_only',
            biometric_only: true,
            unauth_action: 'json_401',
          },
          {
            pattern: '/au-open/*',
            methods: [],
            gate_policy: 'foreign_only',
            allowed_countries: ['AU'],
            unauth_action: 'json_401',
          },
          {
            pattern: '/any-open/*',
            methods: [],
            gate_policy: 'foreign_only',
            allowed_countries: ['*'],
            unauth_action: 'json_401',
          },
        ],
      },
    });

    const makeBotReq = (path: string): CloudflareIncomingRequest => {
      const req = new Request(`https://${hostname}${path}`, {
        headers: { Accept: 'application/json' },
      }) as CloudflareIncomingRequest;
      Object.defineProperty(req, 'cf', {
        value: { country: 'US', asn: 15169, verifiedBotCategory: 'Search Engine Crawler' },
      });
      return req;
    };

    for (const blockedPath of ['/bio-only/feed', '/us-only/feed', '/deny-all/feed', '/conflict/bio/feed']) {
      const res = await botGuard.evaluateRequest(makeBotReq(blockedPath));
      expect(res.action, `verified bot must be blocked on ${blockedPath}`).toBe('respond');
      if (res.action === 'respond') {
        expect(res.response.status).toBe(401);
      }
    }

    for (const allowedPath of ['/au-open/feed', '/any-open/feed']) {
      const res = await botGuard.evaluateRequest(makeBotReq(allowedPath));
      expect(res.action, `verified bot should be allowed on ${allowedPath}`).toBe('allow');
      if (res.action === 'allow') {
        expect(res.context.decision).toBe('verified_bot');
      }
    }

    // 2. LOW-03: verifyEdgeJwt rejects RFC 7515 `crit` and RFC 7797 non-true `b64` protected headers
    const signCustomPqcJwt = (header: Record<string, unknown>): string => {
      const headerB64 = toBase64Url(testEncoder.encode(JSON.stringify(header)));
      const payloadB64 = toBase64Url(
        testEncoder.encode(
          JSON.stringify({
            iss: authOrigin,
            sub: 'usr_p10_jwt',
            aud: hostname,
            iat: nowSec,
            exp: nowSec + 300,
            jti: 'jti_p10_jwt',
            kyc_verified: true,
            kyc_lane: 'default_id_sms',
            country: 'AU',
          }),
        ),
      );
      const sigBytes = ml_dsa87.sign(testEncoder.encode(`${headerB64}.${payloadB64}`), bundle.privateKey);
      return `${headerB64}.${payloadB64}.${toBase64Url(sigBytes)}`;
    };

    for (const badHeader of [
      { alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid, crit: ['exp'] },
      { alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid, crit: [] },
      { alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid, crit: null },
      { alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid, b64: false },
      { alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid, b64: null },
      { alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid, b64: 'true' },
      { alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid, b64: 1 },
    ]) {
      const res = await verifyEdgeJwt(signCustomPqcJwt(badHeader), bundle.jwks, {
        expectedIssuer: authOrigin,
        expectedAudience: hostname,
      });
      expect(res.valid, `header ${JSON.stringify(badHeader)} must be rejected`).toBe(false);
      if (!res.valid) {
        expect(res.code).toBe('malformed');
      }
    }

    // Explicit `b64: true` (standard base64url encoding) without `crit` remains accepted
    const okB64True = await verifyEdgeJwt(
      signCustomPqcJwt({ alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid, b64: true }),
      bundle.jwks,
      { expectedIssuer: authOrigin, expectedAudience: hostname },
    );
    expect(okB64True.valid).toBe(true);
  });

  it('Internal Pentest #12 (INFO-01): createExpressMiddleware reads bounded raw POST /__23pass/callback streams when req.body is undefined and returns 413 above 64 KiB', async () => {
    const { Readable } = await import('node:stream');
    const expressMw = createExpressMiddleware({
      siteKey: 'pk_live_info01_express',
      secretKey: 'sk_live_info01_express_secret_1234',
      authOrigin: 'https://auth.23pass.com',
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname: 'express.example.com.au',
        mode: 'enforce',
        gate_policy: 'all_traffic',
        min_identity_strength: 'lite',
      },
    });

    // Oversized (>64 KiB) raw stream returns 413 without buffering unbounded chunks
    const oversizedStream = Readable.from([Buffer.alloc(70 * 1024, 0x61)]);
    const oversizedReq = Object.assign(oversizedStream, {
      method: 'POST',
      url: '/__23pass/callback',
      originalUrl: '/__23pass/callback',
      headers: {
        host: 'express.example.com.au',
        'content-type': 'application/x-www-form-urlencoded',
        'x-forwarded-proto': 'https',
        'cf-ipcountry': 'AU',
      },
      socket: { encrypted: true, remoteAddress: '127.0.0.1' },
    });

    let bodyOut = '';
    const mockRes = {
      statusCode: 0,
      setHeader() {
        return this;
      },
      getHeader() {
        return undefined;
      },
      send(chunk: string | Buffer) {
        bodyOut += String(chunk);
        return this;
      },
      end(chunk?: string | Buffer) {
        if (chunk) bodyOut += String(chunk);
        return this;
      },
    };

    await expressMw(oversizedReq as never, mockRes as never, () => {});
    expect(mockRes.statusCode).toBe(413);
    expect(bodyOut).toContain('64 KiB');
  });

  it('Internal Pentest #11 (HIGH-02, INFO-03, INFO-05): rejects suspicious callback/probe paths, enforces canonical base64url trailing bits, and clears __Host-23pass_cb_state on JSON token-mode 200 OK', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_p11_mw_secret_0123456789';
    const hostname = 'p11.example.com.au';

    const guard = new Pass23Guard({
      siteKey: 'pk_live_p11_mw',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_listed',
        gate_policy: 'all_traffic',
        protected_routes: [
          {
            pattern: '/admin/*',
            methods: [],
            gate_policy: 'all_traffic',
            min_identity_strength: 'standard',
            unauth_action: 'auto',
          },
        ],
        jwks: bundle.jwks,
      },
    });

    // 1. HIGH-02: Suspicious raw paths canonicalizing to `/__23pass/callback` MUST NOT trigger signed probe or callback
    const probeChallenge = await createProbeChallenge(secretKey);
    const cbTok = await signTestEdgeJwt(
      {
        userId: 'usr_p11_cb',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
      },
      bundle,
    );

    for (const suspiciousPath of [
      '/admin/../__23pass/callback',
      '/admin/%2e%2e/__23pass/callback',
      '/admin/..;x/__23pass/callback',
    ]) {
      // Signed probe on suspicious path falls through to `/admin/*` 401 gate (never 200 probe proof)
      const probeRes = await guard.evaluateRequest(
        new Request(`https://${hostname}/__23pass/callback`, {
          method: 'GET',
          headers: {
            'CF-IPCountry': 'AU',
            Accept: 'application/json',
            'X-23Pass-Probe': probeChallenge.header,
          },
        }),
        { rawPathname: suspiciousPath },
      );
      expect(probeRes.action, `probe on ${suspiciousPath} must not allow`).toBe('respond');
      if (probeRes.action === 'respond') {
        expect(probeRes.response.status, `probe on ${suspiciousPath} must be gated (401)`).toBe(401);
      }

      // POST callback on suspicious path falls through to `/admin/*` 401 gate (never 200/303 callback)
      const postRes = await guard.evaluateRequest(
        new Request(`https://${hostname}/__23pass/callback`, {
          method: 'POST',
          headers: {
            'CF-IPCountry': 'AU',
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'Sec-Fetch-Site': 'same-origin',
          },
          body: JSON.stringify({ pass_token: cbTok.token, next: '/admin/panel', mode: 'token' }),
        }),
        { rawPathname: suspiciousPath },
      );
      expect(postRes.action, `callback on ${suspiciousPath} must not allow`).toBe('respond');
      if (postRes.action === 'respond') {
        expect(postRes.response.status, `callback on ${suspiciousPath} must be gated (401)`).toBe(401);
      }
    }

    // Matrix param directly on `/__23pass/callback;x=1` does not enter probe or callback
    const matrixProbeRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback;x=1`, {
        method: 'GET',
        headers: {
          'CF-IPCountry': 'AU',
          'X-23Pass-Probe': probeChallenge.header,
        },
      }),
    );
    expect(matrixProbeRes.action).toBe('allow');

    // Clean `/__23pass/callback` signed probe still works
    const cleanProbeRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'GET',
        headers: { 'X-23Pass-Probe': probeChallenge.header },
      }),
    );
    expect(cleanProbeRes.action).toBe('respond');
    if (cleanProbeRes.action === 'respond') {
      expect(cleanProbeRes.response.status).toBe(200);
    }

    // 2. INFO-05: JSON token-mode 200 OK callback clears consumed `__Host-23pass_cb_state` cookie
    const gateRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/admin/dashboard`, {
        method: 'GET',
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(gateRes.action).toBe('respond');
    const gateLoc =
      gateRes.action === 'respond' ? new URL(gateRes.response.headers.get('Location')!) : null;
    const cbStateHash = gateLoc?.searchParams.get('cb_state_hash') ?? '';
    expect(cbStateHash).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const stateCookiePair =
      gateRes.action === 'respond'
        ? (
            gateRes.response.headers
              .getSetCookie()
              .find((c) => c.startsWith('__Host-23pass_cb_state=')) ?? ''
          ).split(';')[0]!
        : '';
    expect(stateCookiePair).toContain('__Host-23pass_cb_state=');

    const boundCbTok = await signTestEdgeJwt(
      {
        userId: 'usr_p11_json_clear',
        tenantHostname: hostname,
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
        tokenUse: 'callback',
        cbStateHash,
      },
      bundle,
    );
    const jsonCbRes = await guard.evaluateRequest(
      new Request(`https://${hostname}/__23pass/callback`, {
        method: 'POST',
        headers: {
          'CF-IPCountry': 'AU',
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          Cookie: stateCookiePair,
        },
        body: new URLSearchParams({ pass_token: boundCbTok.token, next: '/admin/dashboard' }).toString(),
      }),
    );
    expect(jsonCbRes.action).toBe('respond');
    if (jsonCbRes.action === 'respond') {
      expect(jsonCbRes.response.status).toBe(200);
      expect(jsonCbRes.response.headers.get('Cache-Control')).toBe('no-store');
      const setCookies = jsonCbRes.response.headers.getSetCookie();
      expect(
        setCookies.some((c) => c.startsWith('__Host-23pass_cb_state=;') && c.includes('Max-Age=0')),
      ).toBe(true);
      expect(await jsonCbRes.response.json()).toMatchObject({ ok: true, user_id: 'usr_p11_json_clear' });
    }

    // 3. INFO-03: Canonical RFC 4648 §3.5 base64url trailing-bit validation in middleware crypto
    expect(Array.from(fromBase64Url('AA'))).toEqual([0x00]);
    expect(Array.from(fromBase64Url('_w'))).toEqual([0xff]);
    expect(Array.from(fromBase64Url('AAA'))).toEqual([0x00, 0x00]);
    expect(Array.from(fromBase64Url('__8'))).toEqual([0xff, 0xff]);
    for (const nonCanonical of ['AB', '_x', '_z', 'AAB', '__9', '__-', '__-']) {
      expect(() => fromBase64Url(nonCanonical), nonCanonical).toThrow(
        'Invalid canonical base64url string',
      );
    }
  });

  it('enforces allowed_ip_ranges across site, per-route narrowing, disjoint fail-closed, ip_allowlist bypass, IPv6, and monitor mode without CIDR leakage', async () => {
    const bundle = await generateTestMlDsa87Bundle();
    const authOrigin = 'https://auth.23pass.com';
    const secretKey = 'sk_live_ipr_mw_secret_0123456789';
    const hostname = 'corp.example.com.au';

    const basePolicy = {
      hostname,
      mode: 'enforce' as const,
      route_strategy: 'protect_listed' as const,
      gate_policy: 'foreign_only' as const,
      min_identity_strength: 'standard' as const,
      allow_verified_bots: true,
      allowed_ip_ranges: ['203.0.113.0/24', '2001:db8:abcd::/48'],
      ip_allowlist: ['198.51.100.99'],
      protected_routes: [
        { pattern: '/corp/*', methods: [], gate_policy: 'foreign_only' as const, unauth_action: 'json_401' as const },
        {
          pattern: '/corp/narrow/*',
          methods: [],
          gate_policy: 'foreign_only' as const,
          allowed_ip_ranges: ['203.0.113.128/25'],
          unauth_action: 'json_401' as const,
        },
        {
          pattern: '/corp/disjoint/*',
          methods: [],
          gate_policy: 'foreign_only' as const,
          allowed_ip_ranges: ['203.0.113.0/25'],
          unauth_action: 'json_401' as const,
        },
        {
          pattern: '/corp/disjoint/*',
          methods: [],
          gate_policy: 'foreign_only' as const,
          allowed_ip_ranges: ['203.0.113.128/25'],
          unauth_action: 'json_401' as const,
        },
        {
          pattern: '/corp/denyall/*',
          methods: [],
          gate_policy: 'foreign_only' as const,
          allowed_ip_ranges: [] as string[],
          unauth_action: 'json_401' as const,
        },
      ],
      jwks: bundle.jwks,
    };

    const guard = new Pass23Guard({
      siteKey: 'pk_live_ipr_mw',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: basePolicy,
    });

    // 1. Matching IPv4, IPv4-mapped IPv6, and IPv6 are permitted on domestic fast-path
    for (const ip of ['203.0.113.42', '::ffff:203.0.113.42', '2001:db8:abcd::1']) {
      const ok = await guard.evaluateRequest(
        new Request(`https://${hostname}/corp/dashboard`, {
          method: 'GET',
          headers: { 'CF-IPCountry': 'AU', 'CF-Connecting-IP': ip, Accept: 'application/json' },
        }),
      );
      expect(ok.action, `Expected allow for ${ip}`).toBe('allow');
    }

    // 2. Non-matching IP is blocked 403 ip_range_not_allowed EVEN WITH valid session cookie, zero CIDR leakage
    const nowSec = Math.floor(Date.now() / 1000);
    const sessionCookie = await sealEdgeSessionToken(
      {
        iss: authOrigin,
        sub: 'usr_corp_1',
        aud: hostname,
        jti: 'jti_corp_1',
        exp: nowSec + 3600,
        iat: nowSec - 10,
        country: 'AU',
        session_country: 'AU',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
      },
      secretKey,
    );
    const blocked = await guard.evaluateRequest(
      new Request(`https://${hostname}/corp/dashboard`, {
        method: 'GET',
        headers: {
          'CF-IPCountry': 'AU',
          'CF-Connecting-IP': '198.51.100.5',
          Accept: 'application/json',
          Cookie: `__Host-23pass_session=${sessionCookie}`,
        },
      }),
    );
    expect(blocked.action).toBe('respond');
    if (blocked.action === 'respond') {
      expect(blocked.response.status).toBe(403);
      expect(blocked.response.headers.get('X-23Pass-Block-Reason')).toBe('ip_range_not_allowed');
      const bodyText = await blocked.response.text();
      expect(bodyText).toContain('ip_range_not_allowed');
      expect(bodyText).not.toContain('203.0.113');
      expect(bodyText).not.toContain('2001:db8');
    }

    // 3. Missing client IP fails closed when allowed_ip_ranges is restricted
    const missingIp = await guard.evaluateRequest(
      new Request(`https://${hostname}/corp/dashboard`, {
        method: 'GET',
        headers: { 'CF-IPCountry': 'AU', Accept: 'application/json' },
      }),
    );
    expect(missingIp.action).toBe('respond');
    if (missingIp.action === 'respond') {
      expect(missingIp.response.status).toBe(403);
    }

    // 4. ip_allowlist bypasses allowed_ip_ranges completely (precedence)
    const bypass = await guard.evaluateRequest(
      new Request(`https://${hostname}/corp/dashboard`, {
        method: 'GET',
        headers: { 'CF-IPCountry': 'US', 'CF-Connecting-IP': '198.51.100.99' },
      }),
    );
    expect(bypass.action).toBe('allow');
    if (bypass.action === 'allow') {
      expect(bypass.context.decision).toBe('ip_allowlist');
    }

    // 5. Per-route narrowing blocks lower half of /24, allows upper half
    const narrowBlk = await guard.evaluateRequest(
      new Request(`https://${hostname}/corp/narrow/secret`, {
        method: 'GET',
        headers: { 'CF-IPCountry': 'AU', 'CF-Connecting-IP': '203.0.113.10', Accept: 'application/json' },
      }),
    );
    expect(narrowBlk.action).toBe('respond');
    if (narrowBlk.action === 'respond') {
      expect(narrowBlk.response.status).toBe(403);
    }
    const narrowOk = await guard.evaluateRequest(
      new Request(`https://${hostname}/corp/narrow/secret`, {
        method: 'GET',
        headers: { 'CF-IPCountry': 'AU', 'CF-Connecting-IP': '203.0.113.200', Accept: 'application/json' },
      }),
    );
    expect(narrowOk.action).toBe('allow');

    // 6. Disjoint overlapping rules intersect to [] (fail-closed) and explicit [] fails closed
    for (const [path, ip] of [
      ['/corp/disjoint/x', '203.0.113.10'],
      ['/corp/disjoint/x', '203.0.113.200'],
      ['/corp/denyall/x', '203.0.113.42'],
    ] as const) {
      const failClosed = await guard.evaluateRequest(
        new Request(`https://${hostname}${path}`, {
          method: 'GET',
          headers: { 'CF-IPCountry': 'AU', 'CF-Connecting-IP': ip, Accept: 'application/json' },
        }),
      );
      expect(failClosed.action).toBe('respond');
      if (failClosed.action === 'respond') {
        expect(failClosed.response.status).toBe(403);
      }
    }

    // 7. Monitor mode allows non-matching IP with monitor_would_gate decision
    const monGuard = new Pass23Guard({
      siteKey: 'pk_live_ipr_mw',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: { ...basePolicy, mode: 'monitor' },
    });
    const monRes = await monGuard.evaluateRequest(
      new Request(`https://${hostname}/corp/dashboard`, {
        method: 'GET',
        headers: { 'CF-IPCountry': 'AU', 'CF-Connecting-IP': '198.51.100.5' },
      }),
    );
    expect(monRes.action).toBe('allow');
    if (monRes.action === 'allow') {
      expect(monRes.context.decision).toBe('monitor_would_gate');
    }
  });

  it('Internal Pentest #16 (P16-HIGH-01, P16-MED-06, P16-LOW-05, P16-LOW-06, P16-INFO-01): blocks IPv6->IPv4 CIDR bypass & /0 runtime match, bounds XFF hops, validates Host ports & origins, and rejects future iat', async () => {
    const authOrigin = 'https://auth.23pass.com';
    const hostname = 'p16.example.com.au';
    const secretKey = 'sk_live_p16_mw_secret_0123456789';
    const bundle = await generateTestMlDsa87Bundle();

    // 1. P16-HIGH-01: ::/80, ::/1, ::ffff:0:0/95, 0.0.0.0/0, ::/0 in ip_allowlist MUST NOT allow IPv4 clients
    const bypassGuard = new Pass23Guard({
      siteKey: 'pk_live_p16_mw',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'all_traffic',
        min_identity_strength: 'standard',
        ip_allowlist: ['::/80', '::/1', '::ffff:0:0/95', '0.0.0.0/0', '::/0', '::ffff:203.0.113.0/120'],
        jwks: bundle.jwks,
      },
    });
    for (const attackerIp of ['198.51.100.5', '::ffff:198.51.100.5', '1.1.1.1']) {
      const blocked = await bypassGuard.evaluateRequest(
        new Request(`https://${hostname}/admin/secret`, {
          headers: { 'CF-IPCountry': 'US', 'CF-Connecting-IP': attackerIp, Accept: 'application/json' },
        }),
      );
      expect(blocked.action).toBe('respond');
      if (blocked.action === 'respond') {
        expect(blocked.response.status).toBe(401);
      }
    }
    // Legitimate IPv4-mapped CIDR ::ffff:203.0.113.0/120 unwraps to 203.0.113.0/24
    const mappedOk = await bypassGuard.evaluateRequest(
      new Request(`https://${hostname}/admin/secret`, {
        headers: { 'CF-IPCountry': 'US', 'CF-Connecting-IP': '203.0.113.42', Accept: 'application/json' },
      }),
    );
    expect(mappedOk.action).toBe('allow');
    if (mappedOk.action === 'allow') {
      expect(mappedOk.context.decision).toBe('ip_allowlist');
    }

    // 2. P16-MED-06: Hop-bounded XFF selection stops spoofing behind CGNAT / private proxy hops
    const { resolveTrustedClientIp } = await import('./geo-ip.js');
    const cgnatSpoof = resolveTrustedClientIp(
      new Headers({ 'x-forwarded-for': '203.0.113.10, 100.64.12.34' }),
      '10.0.0.5',
      'auto',
      false,
      false,
      1,
    );
    expect(cgnatSpoof?.normalizedIp).toBe('100.64.12.34');
    expect(cgnatSpoof?.normalizedIp).not.toBe('203.0.113.10');

    // 3. P16-LOW-05: Express middleware rejects invalid port in Host header with 400 instead of throwing 500
    const expressP16 = createExpressMiddleware({
      siteKey: 'pk_live_p16_exp',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'all_traffic',
      },
    });
    let expStatus = 200;
    let expBody = '';
    let expNext = false;
    await expressP16(
      {
        method: 'GET',
        originalUrl: '/admin',
        protocol: 'https',
        headers: { host: 'p16.example.com.au:99999', 'cf-ipcountry': 'AU' },
      },
      {
        get statusCode() {
          return expStatus;
        },
        set statusCode(v: number) {
          expStatus = v;
        },
        setHeader() {},
        end(b?: string) {
          expBody = b ?? '';
        },
      },
      () => {
        expNext = true;
      },
    );
    expect(expNext).toBe(false);
    // isSafeHostHeader rejects invalid port :99999 and clamps host cleanly without crashing with 500
    expect(expStatus).toBe(401);
    expect(expBody).not.toContain('99999');

    // 4. P16-LOW-06: buildPass23LoginUrl refuses authOrigin URLs with paths, queries, or backslashes
    const { buildPass23LoginUrl } = await import('./login.js');
    expect(() =>
      buildPass23LoginUrl({
        clientId: 'p23oidc_test',
        redirectUri: 'https://app.example.com.au/cb',
        state: 'state_123456',
        nonce: 'nonce_123456',
        codeChallenge: 'a'.repeat(43),
        authOrigin: 'https://auth.23pass.com/evil-path?x=1',
      }),
    ).toThrow(/authOrigin|origin|path/i);

    // 5. P16-INFO-01: verifyEdgeJwt rejects tokens with future iat beyond 60s clock skew
    const nowSec = Math.floor(Date.now() / 1000);
    const futurePayload = {
      iss: authOrigin,
      sub: 'usr_future_iat',
      aud: hostname,
      iat: nowSec + 600,
      exp: nowSec + 1800,
      jti: 'jti_future_iat',
      kyc_verified: true,
      kyc_lane: 'default_id_sms',
      kyc_strength: 'standard',
      country: 'AU',
    };
    const headerB64 = toBase64Url(testEncoder.encode(JSON.stringify({ alg: 'ML-DSA-87', typ: 'JWT', kid: bundle.kid })));
    const payloadB64 = toBase64Url(testEncoder.encode(JSON.stringify(futurePayload)));
    const sigInput = testEncoder.encode(`${headerB64}.${payloadB64}`);
    const sig = ml_dsa87.sign(sigInput, bundle.privateKey);
    const futureJwt = `${headerB64}.${payloadB64}.${toBase64Url(sig)}`;
    const futureRes = await verifyEdgeJwt(futureJwt, bundle.jwks, {
      expectedIssuer: authOrigin,
      expectedAudience: hostname,
    });
    expect(futureRes.valid).toBe(false);
    if (!futureRes.valid) {
      expect(futureRes.code).toBe('invalid_claims');
    }
  });

  it('Internal Pentest #17 (P17-HIGH-02, P17-MED-09, P17-LOW-08, P17-LOW-09, P17-LOW-12): countryVerified gating, X-Real-IP hardening, mergeProtectedRouteRules fallback, cache key hops & callback path guard', async () => {
    const authOrigin = 'https://auth.23pass.com.au';
    const hostname = 'p17.example.com.au';
    const secretKey = 'sk_live_p17_secret_key_0123456789';

    // 1. P17-HIGH-02: In auto mode without pinned CDN or edge /api/v1/geo confirmation,
    // spoofed non-AU CDN headers (e.g. CF-IPCountry: NZ) MUST NOT satisfy allowed_physical_countries: ['NZ']
    const autoGuard = new Pass23Guard({
      siteKey: 'pk_live_p17_geo',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'auto',
      geoLookup: false,
      localOnly: true,
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'all_traffic',
        allowed_physical_countries: ['NZ'],
      },
    });
    const spoofedNz = await autoGuard.evaluateRequest(
      new Request(`https://${hostname}/nz-only`, {
        headers: { 'CF-IPCountry': 'NZ', Accept: 'application/json' },
      }),
    );
    expect(spoofedNz.action).toBe('respond');
    if (spoofedNz.action === 'respond') {
      expect(spoofedNz.response.status).toBe(403);
      expect(spoofedNz.response.headers.get('X-23Pass-Block-Reason')).toBe('physical_country_not_allowed');
    }

    // With pinned trustedGeoProvider: 'cloudflare', CF-IPCountry: NZ IS verified and reaches auth gate (401, not 403 country block)
    const pinnedGuard = new Pass23Guard({
      siteKey: 'pk_live_p17_geo',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      geoLookup: false,
      localOnly: true,
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'all_traffic',
        allowed_physical_countries: ['NZ'],
      },
    });
    const pinnedNz = await pinnedGuard.evaluateRequest(
      new Request(`https://${hostname}/nz-only`, {
        headers: { 'CF-IPCountry': 'NZ', Accept: 'application/json' },
      }),
    );
    expect(pinnedNz.action).toBe('respond');
    if (pinnedNz.action === 'respond') {
      expect(pinnedNz.response.status).toBe(401);
    }

    // 2. P17-MED-09: No X-Real-IP fallback on `gcp` or when X-Forwarded-For is present & unparseable
    const { resolveTrustedClientIp } = await import('./geo-ip.js');
    const gcpNoXff = resolveTrustedClientIp(
      new Headers({ 'x-real-ip': '203.0.113.99' }),
      '10.0.0.2',
      'gcp',
      false,
      false,
      1,
    );
    expect(gcpNoXff?.normalizedIp).toBe('10.0.0.2');
    const badXffNoFallback = resolveTrustedClientIp(
      new Headers({ 'x-forwarded-for': 'not-an-ip', 'x-real-ip': '203.0.113.99' }),
      '10.0.0.2',
      'auto',
      false,
      false,
      1,
    );
    expect(badXffNoFallback?.normalizedIp).toBe('10.0.0.2');

    // 3. P17-LOW-08: mergeProtectedRouteRules falls back to [] when allowed_countries is omitted
    const { mergeProtectedRouteRules } = await import('./route-matcher.js');
    const merged = mergeProtectedRouteRules(
      [
        {
          pattern: '/a',
          methods: ['GET'],
          gate_policy: 'all_traffic',
          min_identity_strength: 'standard',
          allowed_countries: ['AU'],
          allowed_physical_countries: ['*'],
          allowed_ip_ranges: ['*'],
          unauth_action: 'auto',
        },
        {
          pattern: '/a',
          methods: ['GET'],
          gate_policy: 'all_traffic',
          min_identity_strength: 'standard',
          allowed_countries: undefined as unknown as string[],
          allowed_physical_countries: ['*'],
          allowed_ip_ranges: ['*'],
          unauth_action: 'auto',
        },
      ],
      {
        gate_policy: 'all_traffic',
        min_identity_strength: 'standard',
      },
    );
    expect(merged.allowed_countries).toEqual(['AU']);

    // 4. P17-LOW-09: Cached Cloudflare Worker guard key includes trustedProxyHops
    const { createCloudflareWorkerHandler } = await import('./index.js');
    const worker = createCloudflareWorkerHandler<{ HOPS: number }>({
      config: (env) => ({
        siteKey: 'pk_live_p17_hops',
        secretKey,
        authOrigin,
        trustedGeoProvider: 'auto',
        trustedProxyHops: env.HOPS,
        trustForwardedHeadersWithoutPeerIp: true,
        geoLookup: false,
        localOnly: true,
        fallbackPolicy: {
          hostname,
          mode: 'enforce',
          route_strategy: 'protect_all',
          gate_policy: 'all_traffic',
          ip_allowlist: ['203.0.113.55'],
        },
      }),
      fetchImpl: async () => new Response('ok', { status: 200 }),
    });
    const xff = '203.0.113.55, 198.51.100.7';
    const hop1Res = await worker.fetch(
      new Request(`https://${hostname}/panel`, {
        headers: { 'x-forwarded-for': xff, Accept: 'application/json' },
      }),
      { HOPS: 1 },
      { waitUntil() {} },
    );
    expect(hop1Res.status).toBe(401);
    const hop2Res = await worker.fetch(
      new Request(`https://${hostname}/panel`, {
        headers: { 'x-forwarded-for': xff, Accept: 'application/json' },
      }),
      { HOPS: 2 },
      { waitUntil() {} },
    );
    expect(hop2Res.status).toBe(200);

    // 5. P17-LOW-12: Express middleware does NOT consume req body on suspicious callback path (e.g. /foo/../__23pass/callback)
    const expMw = createExpressMiddleware({
      siteKey: 'pk_live_p17_cb',
      secretKey,
      authOrigin,
      trustedGeoProvider: 'cloudflare',
      localOnly: true,
      fallbackPolicy: {
        hostname,
        mode: 'enforce',
        route_strategy: 'protect_all',
        gate_policy: 'all_traffic',
      },
    });
    let streamReadAttempted = false;
    let status = 200;
    await expMw(
      {
        method: 'POST',
        originalUrl: '/foo/../__23pass/callback',
        protocol: 'https',
        headers: { host: hostname, 'cf-ipcountry': 'AU', accept: 'application/json' },
        on() {
          streamReadAttempted = true;
        },
      } as never,
      {
        get statusCode() {
          return status;
        },
        set statusCode(v: number) {
          status = v;
        },
        setHeader() {},
        end() {},
      },
      () => {},
    );
    expect(streamReadAttempted).toBe(false);
    expect([400, 401]).toContain(status);
  });

  it('never triggers Cloudflare Workers Illegal invocation when globalThis.fetch enforces global receiver', async () => {
    const origFetch = globalThis.fetch;
    const calls: string[] = [];
    // Simulate workerd's strict receiver check on globalThis.fetch
    globalThis.fetch = function strictWorkerFetch(
      this: unknown,
      input: RequestInfo | URL,
      _init?: RequestInit,
    ): Promise<Response> {
      if (this !== undefined && this !== globalThis) {
        throw new TypeError('Illegal invocation');
      }
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      if (url.endsWith('/api/v1/metrics')) {
        return Promise.resolve(new Response(JSON.stringify({ ok: true }), { status: 200 }));
      }
      if (url.includes('/api/v1/policy')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              version: 1,
              site_key: 'pk_live_workers_strict',
              hostname: 'workers-strict.example.com',
              display_name: 'Workers Strict',
              status: 'active',
              mode: 'monitor',
              route_strategy: 'protect_all',
              protected_routes: [],
              gate_policy: 'all_traffic',
              min_identity_strength: 'standard',
              session_ttl_days: 30,
              block_au_vpns: true,
              allow_verified_bots: true,
              fail_open: false,
              allowed_bot_categories: [],
              bypass_paths: [],
              ip_allowlist: [],
              auth_origin: 'https://auth.23pass.com',
              jwks: { keys: [] },
              revoked_users: {},
              au_vpn_asns: [],
              updated_at: new Date().toISOString(),
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({ valid: true }), { status: 200 }));
    } as typeof fetch;

    try {
      const guard = new Pass23Guard({
        siteKey: 'pk_live_workers_strict',
        secretKey: 'sk_live_workers_strict_secret_key_0123456789',
        authOrigin: 'https://auth.23pass.com',
        trustedGeoProvider: 'cloudflare',
        reportMetrics: true,
        metricsFlushThreshold: 1,
        metricsFlushIntervalMs: 0,
      });

      const pending: Promise<unknown>[] = [];
      const res = await guard.evaluateRequest(
        makeCfRequest(
          'https://workers-strict.example.com/portal',
          undefined,
          { country: 'AU', asn: 1221 },
        ),
        { waitUntil: (p) => pending.push(p) },
      );
      expect(res.action).toBe('allow');
      await Promise.all(pending);
      await guard.flushMetrics();

      expect(calls.some((u) => u.includes('/api/v1/policy'))).toBe(true);
      expect(calls.some((u) => u.endsWith('/api/v1/metrics'))).toBe(true);

      const verified = await verifyPass23Token({
        secretKey: 'sk_live_workers_strict_secret_key_0123456789',
        token: 'tok_strict',
        authOrigin: 'https://auth.23pass.com',
      });
      expect(verified.valid).toBe(true);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

