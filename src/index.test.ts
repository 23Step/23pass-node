import { describe, expect, it } from 'vitest';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import type { JWK, JSONWebKeySet } from 'jose';
import {
  Pass23Guard,
  createCloudflarePagesMiddleware,
  createCloudflareWorkerHandler,
  createExpressMiddleware,
  createHonoMiddleware,
  createProbeChallenge,
  signProbeResponseProof,
  verifyPass23Token,
  type CloudflareExecutionContextLike,
  type CloudflareIncomingRequest,
  type CloudflareRequestCf,
  type KycStrength,
  type Pass23RequestContext,
  type SdkVerificationLane,
} from './index.js';
import { toBase64Url } from './crypto.js';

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
    country: string;
    issuer: string;
    tokenUse?: 'session' | 'callback' | 'sdk_action';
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
  if (input.tokenUse) payload.token_use = input.tokenUse;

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

describe('@23pass/node Route Guard Middleware & Action Widget Verifier', () => {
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

    // 4. Unverified GET /admin/users redirects 302 to auth.23pass.com.au/verify
    const unauthAdmin = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/admin/users', {
        headers: { 'CF-IPCountry': 'AU', Accept: 'text/html' },
      }),
    );
    expect(unauthAdmin.action).toBe('respond');
    if (unauthAdmin.action === 'respond') {
      expect(unauthAdmin.response.status).toBe(302);
      expect(unauthAdmin.response.headers.get('Location')).toContain(`${authOrigin}/verify`);
    }

    // 5. Redeem ML-DSA-87 callback handoff offline via cached JWKS -> seals 30-day AES-256-GCM cookie
    const minted = await signTestEdgeJwt(
      {
        userId: 'usr-au-42',
        tenantHostname: 'portal.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
      },
      bundle,
    );

    const cbRes = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ pass_token: minted.token, next: '/admin/users' }).toString(),
      }),
    );
    expect(cbRes.action).toBe('respond');
    let cookiePair = '';
    if (cbRes.action === 'respond') {
      expect(cbRes.response.status).toBe(303);
      expect(cbRes.response.headers.get('Location')).toBe('/admin/users');
      const setCookie = cbRes.response.headers.get('Set-Cookie') ?? '';
      expect(setCookie).toContain('__Host-23pass_session=v2pqc.');
      expect(setCookie).toContain('Max-Age=2592000'); // 30 days
      cookiePair = setCookie.split(';')[0]!;
    }

    // 6. Replaying the same one-time callback token is blocked
    const replayCb = await guard.evaluateRequest(
      new Request('https://portal.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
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

  it('adapts cleanly to Express middleware and Action Widget verifyPass23Token', async () => {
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
      new Request('https://portal.example.com.au/__23pass/callback?pass_token=tok_fast&next=%2Fadmin', {
        method: 'GET',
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
    const minted = await signTestEdgeJwt(
      {
        userId: 'usr-au-geo-1',
        tenantHostname: 'shop.example.com.au',
        kycLane: 'default_id_sms',
        kycStrength: 'standard',
        country: 'AU',
        issuer: authOrigin,
      },
      bundle,
    );
    const cb = await autoGuard.evaluateRequest(
      new Request('https://shop.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ pass_token: minted.token, next: '/checkout/start' }).toString(),
      }),
    );
    expect(cb.action).toBe('respond');
    const cookiePair =
      cb.action === 'respond' ? (cb.response.headers.get('Set-Cookie') ?? '').split(';')[0]! : '';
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
    const maskedVpn = await autoGuard.evaluateRequest(
      new Request('https://shop.example.com.au/checkout/start', {
        headers: {
          'CF-IPCountry': 'AU',
          'X-23Pass-CF-ASN': '1221',
          'X-Client-ASN': '9009',
          Accept: 'text/html',
        },
      }),
    );
    expect(maskedVpn.action).toBe('respond');
    if (maskedVpn.action === 'respond') {
      expect(maskedVpn.response.status).toBe(302);
      expect(maskedVpn.response.headers.get('Location')).toContain('reason=au_vpn');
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
    const liteBankToken = await signTestEdgeJwt(
      {
        userId: 'usr-lite-bank',
        tenantHostname: 'bank.example.com.au',
        kycLane: 'lite_bank',
        kycStrength: 'lite',
        country: 'AU',
        issuer: authOrigin,
      },
      bundle,
    );
    const liteCb = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ pass_token: liteBankToken.token, next: '/lite/home' }).toString(),
      }),
    );
    expect(liteCb.action).toBe('respond');
    const liteCookie =
      liteCb.action === 'respond' ? (liteCb.response.headers.get('Set-Cookie') ?? '').split(';')[0]! : '';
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
    if (liteDeniedStandard.action === 'respond') {
      expect(liteDeniedStandard.response.status).toBe(302);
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
      },
      bundle,
    );
    const strongCb = await guard.evaluateRequest(
      new Request('https://bank.example.com.au/__23pass/callback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ pass_token: strongToken.token, next: '/vault/keys' }).toString(),
      }),
    );
    const strongCookie =
      strongCb.action === 'respond' ? (strongCb.response.headers.get('Set-Cookie') ?? '').split(';')[0]! : '';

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

    // 1. Forged / wrong-key probe falls through to normal callback 400 with zero leak
    const forged = await createProbeChallenge('sk_live_wrong_key_000000000000');
    const forgedRes = await guard.evaluateRequest(
      new Request('https://probe.example.com.au/__23pass/callback', {
        headers: { 'X-23Pass-Probe': forged.header },
      }),
    );
    expect(forgedRes.action).toBe('respond');
    if (forgedRes.action === 'respond') {
      expect(forgedRes.response.status).toBe(400);
      const body = (await forgedRes.response.json()) as { error?: string };
      expect(body.error).toBe('Missing pass_token');
    }
    expect(seenSdkHeader).toBe('@23pass/node/2.1.0');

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
      expect(body.sdk_version).toBe('2.1.0');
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
});
