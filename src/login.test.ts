import { describe, expect, it, beforeEach } from 'vitest';
import { SignJWT, exportJWK, generateKeyPair, type JSONWebKeySet } from 'jose';
import {
  buildPass23LoginUrl,
  clearPass23LoginJwksCache,
  createPass23LoginRequest,
  exchangePass23LoginCode,
  fetchPass23LoginUserInfo,
  generatePass23PkcePair,
  verifyPass23LoginIdToken,
} from './login.js';

async function makeTestOidcKeyPair(kid = 'oidc-test-1') {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const publicJwk = await exportJWK(publicKey);
  publicJwk.kid = kid;
  publicJwk.alg = 'RS256';
  publicJwk.use = 'sig';
  const jwks: JSONWebKeySet = { keys: [publicJwk] };
  return { privateKey, jwks, kid };
}

describe('@23pass/node 23Pass Login OIDC + PKCE helpers', () => {
  beforeEach(() => {
    clearPass23LoginJwksCache();
  });

  it('builds PKCE S256 login requests targeting auth.23pass.com/oidc/authorize', async () => {
    const pkce = await generatePass23PkcePair();
    expect(pkce.codeChallengeMethod).toBe('S256');
    expect(pkce.codeVerifier.length).toBeGreaterThanOrEqual(43);

    const req = await createPass23LoginRequest({
      clientId: 'p23oidc_acme_web',
      redirectUri: 'https://acme.com.au/api/auth/callback/23pass',
      minStrength: 'strong',
    });
    const url = new URL(req.authorizeUrl);
    expect(url.origin).toBe('https://auth.23pass.com');
    expect(url.pathname).toBe('/oidc/authorize');
    expect(url.searchParams.get('client_id')).toBe('p23oidc_acme_web');
    expect(url.searchParams.get('scope')).toBe('openid profile pass23:assurance');
    expect(url.searchParams.get('acr_values')).toBe('urn:23pass:strength:strong');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('state')).toBe(req.state);
    expect(url.searchParams.get('nonce')).toBe(req.nonce);

    const customUrl = buildPass23LoginUrl({
      clientId: 'p23oidc_acme_web',
      redirectUri: 'https://acme.com.au/cb',
      codeChallenge: 'abc123',
      state: 'st123',
      scope: 'profile',
    });
    expect(new URL(customUrl).searchParams.get('scope')).toBe('openid profile');
  });

  it('exchanges authorization codes, verifies RS256 id_token via JWKS, and enforces minStrength & nonce', async () => {
    const { privateKey, jwks, kid } = await makeTestOidcKeyPair('oidc-k1');
    const issuer = 'https://auth.23pass.com';
    const clientId = 'p23oidc_acme_web';
    const expectedNonce = 'nonce_xyz_123';

    const signedIdToken = await new SignJWT({
      nonce: expectedNonce,
      acr: 'urn:23pass:strength:standard',
      amr: ['hwk', 'sms', 'idv'],
      kyc_verified: true,
      kyc_strength: 'standard',
      kyc_lane: 'default_id_sms',
      country: 'AU',
      verified_factors: ['passkey', 'sms', 'au_id'],
    })
      .setProtectedHeader({ alg: 'RS256', kid })
      .setIssuer(issuer)
      .setSubject('p23_pairwise_user_001')
      .setAudience(clientId)
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateKey);

    let seenAuthHeader: string | null = null;
    let seenGrantType: string | null = null;

    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === `${issuer}/.well-known/oidc-jwks.json`) {
        return new Response(JSON.stringify(jwks), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url === `${issuer}/oidc/token`) {
        const headers = new Headers(init?.headers);
        seenAuthHeader = headers.get('Authorization');
        const bodyParams = new URLSearchParams(String(init?.body ?? ''));
        seenGrantType = bodyParams.get('grant_type');
        expect(bodyParams.get('code')).toBe('auth_code_999');
        expect(bodyParams.get('code_verifier')).toBe('pkce_verifier_secret');
        return new Response(
          JSON.stringify({
            access_token: 'p23at_demo_access',
            token_type: 'Bearer',
            expires_in: 3600,
            id_token: signedIdToken,
            scope: 'openid profile pass23:assurance',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === `${issuer}/oidc/userinfo`) {
        const headers = new Headers(init?.headers);
        expect(headers.get('Authorization')).toBe('Bearer p23at_demo_access');
        return new Response(
          JSON.stringify({
            sub: 'p23_pairwise_user_001',
            kyc_verified: true,
            kyc_strength: 'standard',
            kyc_lane: 'default_id_sms',
            country: 'AU',
            verified_factors: ['passkey', 'sms', 'au_id'],
            acr: 'urn:23pass:strength:standard',
            amr: ['hwk', 'sms', 'idv'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('Not found', { status: 404 });
    };

    const exchanged = await exchangePass23LoginCode({
      clientId,
      clientSecret: 'p23sec_demo',
      code: 'auth_code_999',
      redirectUri: 'https://acme.com.au/api/auth/callback/23pass',
      codeVerifier: 'pkce_verifier_secret',
      expectedNonce,
      minStrength: 'standard',
      fetchImpl: fakeFetch,
    });

    expect(seenGrantType).toBe('authorization_code');
    expect(seenAuthHeader).toBe(`Basic ${btoa(`${clientId}:p23sec_demo`)}`);
    expect(exchanged.accessToken).toBe('p23at_demo_access');
    expect(exchanged.claims.sub).toBe('p23_pairwise_user_001');
    expect(exchanged.claims.kyc_strength).toBe('standard');
    expect(exchanged.claims.country).toBe('AU');
    expect(exchanged.claims.verified_factors).toEqual(['passkey', 'sms', 'au_id']);

    // Enforce minStrength rejection
    await expect(
      verifyPass23LoginIdToken(signedIdToken, {
        clientId,
        minStrength: 'strong',
        jwks,
      }),
    ).rejects.toThrow(/does not meet required "strong"/i);

    // Enforce nonce mismatch rejection
    await expect(
      verifyPass23LoginIdToken(signedIdToken, {
        clientId,
        expectedNonce: 'wrong_nonce',
        jwks,
      }),
    ).rejects.toThrow(/nonce mismatch/i);

    // Verify UserInfo helper
    const userinfo = await fetchPass23LoginUserInfo({
      accessToken: exchanged.accessToken,
      fetchImpl: fakeFetch,
    });
    expect(userinfo.sub).toBe('p23_pairwise_user_001');
    expect(userinfo.kyc_verified).toBe(true);
  });

  it('refreshes cached OIDC JWKS automatically on key rotation', async () => {
    const first = await makeTestOidcKeyPair('oidc-old');
    const second = await makeTestOidcKeyPair('oidc-new');
    const issuer = 'https://auth.23pass.com';
    const clientId = 'p23oidc_rotate';

    let activeJwks = first.jwks;
    let fetches = 0;
    const fakeFetch: typeof fetch = async (input) => {
      if (String(input) === `${issuer}/.well-known/oidc-jwks.json`) {
        fetches += 1;
        return new Response(JSON.stringify(activeJwks), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('Not found', { status: 404 });
    };

    const makeToken = async (key: CryptoKey, kid: string) =>
      new SignJWT({ kyc_verified: true, kyc_strength: 'lite', country: 'AU' })
        .setProtectedHeader({ alg: 'RS256', kid })
        .setIssuer(issuer)
        .setSubject('p23_rot_user')
        .setAudience(clientId)
        .setIssuedAt()
        .setExpirationTime('10m')
        .sign(key);

    // 1. Verify with old key (primes cache)
    const token1 = await makeToken(first.privateKey, first.kid);
    const claims1 = await verifyPass23LoginIdToken(token1, { clientId, fetchImpl: fakeFetch });
    expect(claims1.sub).toBe('p23_rot_user');
    expect(fetches).toBe(1);

    // 2. Rotate key on server and verify new token (forces single JWKS refresh)
    activeJwks = second.jwks;
    const token2 = await makeToken(second.privateKey, second.kid);
    const claims2 = await verifyPass23LoginIdToken(token2, { clientId, fetchImpl: fakeFetch });
    expect(claims2.sub).toBe('p23_rot_user');
    expect(fetches).toBe(2);

    // 3. Unknown-kid flooding within 30s cooldown MUST NOT trigger additional JWKS fetches (MED-20)
    const bogus = await makeTestOidcKeyPair('oidc-unknown-flood');
    const floodTok = await makeToken(bogus.privateKey, bogus.kid);
    await expect(
      verifyPass23LoginIdToken(floodTok, { clientId, fetchImpl: fakeFetch }),
    ).rejects.toThrow();
    await expect(
      verifyPass23LoginIdToken(floodTok, { clientId, fetchImpl: fakeFetch }),
    ).rejects.toThrow();
    expect(fetches).toBe(2);
  });

  it('enforces OIDC azp claim when multiple audiences are present (MED-20)', async () => {
    const { privateKey, jwks, kid } = await makeTestOidcKeyPair('oidc-azp');
    const issuer = 'https://auth.23pass.com';
    const clientId = 'p23oidc_client_a';

    const missingAzp = await new SignJWT({ kyc_verified: true, kyc_strength: 'standard', country: 'AU' })
      .setProtectedHeader({ alg: 'RS256', kid })
      .setIssuer(issuer)
      .setSubject('p23_user_azp')
      .setAudience([clientId, 'p23oidc_client_b'])
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateKey);

    await expect(
      verifyPass23LoginIdToken(missingAzp, { clientId, jwks }),
    ).rejects.toThrow(/azp/i);

    const validAzp = await new SignJWT({
      kyc_verified: true,
      kyc_strength: 'standard',
      country: 'AU',
      azp: clientId,
    })
      .setProtectedHeader({ alg: 'RS256', kid })
      .setIssuer(issuer)
      .setSubject('p23_user_azp')
      .setAudience([clientId, 'p23oidc_client_b'])
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateKey);

    const verified = await verifyPass23LoginIdToken(validAzp, { clientId, jwks });
    expect(verified.sub).toBe('p23_user_azp');
  });

  it('supports requireHardwareKey (AAL3 / 4FA), email scope claims, and records_match_status', async () => {
    const hwkReq = await createPass23LoginRequest({
      clientId: 'p23oidc_4fa',
      redirectUri: 'https://bank.example.com.au/callback',
      scope: 'openid profile email pass23:assurance',
      minStrength: 'strong',
      requireHardwareKey: true,
    });
    const hwkUrl = new URL(hwkReq.authorizeUrl);
    expect(hwkUrl.searchParams.get('scope')).toBe('openid profile email pass23:assurance');
    expect(hwkUrl.searchParams.get('acr_values')).toBe('urn:23pass:strength:strong:hwk');

    const aal3OnlyUrl = new URL(
      buildPass23LoginUrl({
        clientId: 'p23oidc_4fa',
        redirectUri: 'https://bank.example.com.au/callback',
        codeChallenge: 'chal_4fa',
        state: 'st_4fa',
        requireHardwareKey: true,
      }),
    );
    expect(aal3OnlyUrl.searchParams.get('acr_values')).toBe('urn:23pass:aal:3');

    const { privateKey, jwks, kid } = await makeTestOidcKeyPair('oidc-4fa');
    const issuer = 'https://auth.23pass.com';
    const clientId = 'p23oidc_4fa';

    const noHwkToken = await new SignJWT({
      kyc_verified: true,
      kyc_strength: 'strong',
      records_match_status: 'match',
      hardware_key_verified: false,
      kyc_lane: 'strong_id_sms_bank',
      country: 'AU',
      verified_factors: ['sms', 'bank', 'id'],
    })
      .setProtectedHeader({ alg: 'RS256', kid })
      .setIssuer(issuer)
      .setSubject('p23_no_hwk')
      .setAudience(clientId)
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateKey);

    await expect(
      verifyPass23LoginIdToken(noHwkToken, { clientId, requireHardwareKey: true, jwks }),
    ).rejects.toThrow(/hardware_key_verified/i);

    const hwkEmailToken = await new SignJWT({
      acr: 'urn:23pass:strength:strong:hwk',
      amr: ['hwk', 'user', 'sms', 'bank', 'id'],
      kyc_verified: true,
      kyc_strength: 'strong',
      records_match_status: 'match',
      hardware_key_verified: true,
      kyc_lane: 'strong_id_sms_bank',
      country: 'AU',
      verified_factors: ['sms', 'bank', 'id', 'hardware_key'],
      email: 'alice@bank.example.com.au',
      email_verified: true,
    })
      .setProtectedHeader({ alg: 'RS256', kid })
      .setIssuer(issuer)
      .setSubject('p23_4fa_user')
      .setAudience(clientId)
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateKey);

    const claims = await verifyPass23LoginIdToken(hwkEmailToken, {
      clientId,
      minStrength: 'strong',
      requireHardwareKey: true,
      jwks,
    });
    expect(claims.hardware_key_verified).toBe(true);
    expect(claims.records_match_status).toBe('match');
    expect(claims.email).toBe('alice@bank.example.com.au');
    expect(claims.email_verified).toBe(true);

    const userinfo = await fetchPass23LoginUserInfo({
      accessToken: 'p23at_4fa',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            sub: 'p23_4fa_user',
            kyc_verified: true,
            kyc_strength: 'strong',
            records_match_status: 'match',
            hardware_key_verified: true,
            kyc_lane: 'strong_id_sms_bank',
            country: 'AU',
            verified_factors: ['sms', 'bank', 'id', 'hardware_key'],
            email: 'alice@bank.example.com.au',
            email_verified: true,
            acr: 'urn:23pass:strength:strong:hwk',
            amr: ['hwk', 'user'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    });
    expect(userinfo.hardware_key_verified).toBe(true);
    expect(userinfo.records_match_status).toBe('match');
    expect(userinfo.email).toBe('alice@bank.example.com.au');
    expect(userinfo.email_verified).toBe(true);
  });
});
