import { describe, expect, it, beforeEach } from 'vitest';
import { SignJWT, exportJWK, generateKeyPair, type JSONWebKeySet } from 'jose';
import {
  buildPass23LoginUrl,
  clearPass23LoginJwksCache,
  createPass23LoginRequest,
  exchangePass23LoginCode,
  fetchPass23LoginUserInfo,
  generatePass23PkcePair,
  isPass23KycVerifiedClaims,
  satisfiesPass23LoginStepUp,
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

  it('Internal Pentest #5 (MED-15, LOW-12): IdP-only SSO omits country and defaults kyc_strength/kyc_lane to none; id_token enforces 30s skew, iat bounds, and strict typ', async () => {
    const { privateKey, jwks, kid } = await makeTestOidcKeyPair('oidc-p5');
    const issuer = 'https://auth.23pass.com';
    const clientId = 'p23oidc_p5';
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. MED-15: fetchPass23LoginUserInfo for IdP-only SSO (kyc_verified: false) must NOT fabricate country='AU' or kyc_lane='default_id_sms'
    const ssoUserInfo = await fetchPass23LoginUserInfo({
      accessToken: 'p23at_idp_only',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            sub: 'p23_sso_only_1',
            kyc_verified: false,
            sso_authenticated: true,
            email: 'staff@acme.com.au',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    });
    expect(ssoUserInfo.kyc_verified).toBe(false);
    expect(ssoUserInfo.kyc_strength).toBe('none');
    expect(ssoUserInfo.kyc_lane).toBe('none');
    expect(ssoUserInfo.country).toBeUndefined();

    // 2. MED-15: verifyPass23LoginIdToken for IdP-only SSO with missing kyc_lane defaults to 'none'
    const ssoIdToken = await new SignJWT({
      kyc_verified: false,
      kyc_strength: 'none',
      sso_authenticated: true,
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
      .setIssuer(issuer)
      .setSubject('p23_sso_only_2')
      .setAudience(clientId)
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 600)
      .sign(privateKey);

    const verifiedSso = await verifyPass23LoginIdToken(ssoIdToken, {
      clientId,
      allowIdpOnlySso: true,
      jwks,
    });
    expect(verifiedSso.kyc_verified).toBe(false);
    expect(verifiedSso.kyc_strength).toBe('none');
    expect(verifiedSso.kyc_lane).toBe('none');

    // 3. LOW-12: Reject future iat > now + 30, missing/<=0 iat, and unexpected non-JWT typ
    const futureIatToken = await new SignJWT({ kyc_verified: true, kyc_strength: 'standard', country: 'AU' })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
      .setIssuer(issuer)
      .setSubject('p23_future_iat')
      .setAudience(clientId)
      .setIssuedAt(nowSec + 120)
      .setExpirationTime(nowSec + 600)
      .sign(privateKey);
    await expect(verifyPass23LoginIdToken(futureIatToken, { clientId, jwks })).rejects.toThrow(/iat/i);

    const missingIatToken = await new SignJWT({ kyc_verified: true, kyc_strength: 'standard', country: 'AU' })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
      .setIssuer(issuer)
      .setSubject('p23_missing_iat')
      .setAudience(clientId)
      .setExpirationTime(nowSec + 600)
      .sign(privateKey);
    await expect(verifyPass23LoginIdToken(missingIatToken, { clientId, jwks })).rejects.toThrow(/iat/i);

    for (const badTyp of ['at+jwt', '23pass+sd-jwt', 'dpop+jwt']) {
      const confusedTok = await new SignJWT({ kyc_verified: true, kyc_strength: 'standard', country: 'AU' })
        .setProtectedHeader({ alg: 'RS256', typ: badTyp, kid })
        .setIssuer(issuer)
        .setSubject('p23_bad_typ')
        .setAudience(clientId)
        .setIssuedAt(nowSec)
        .setExpirationTime(nowSec + 600)
        .sign(privateKey);
      await expect(verifyPass23LoginIdToken(confusedTok, { clientId, jwks })).rejects.toThrow(/typ/i);
    }

    // Within 30s clock tolerance (iat = now + 15) succeeds
    const slightSkewTok = await new SignJWT({ kyc_verified: true, kyc_strength: 'standard', country: 'AU' })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
      .setIssuer(issuer)
      .setSubject('p23_slight_skew')
      .setAudience(clientId)
      .setIssuedAt(nowSec + 15)
      .setExpirationTime(nowSec + 600)
      .sign(privateKey);
    const skewClaims = await verifyPass23LoginIdToken(slightSkewTok, { clientId, jwks });
    expect(skewClaims.sub).toBe('p23_slight_skew');
  });

  it('MED-13 (Internal Pentest #11): enforces minStrength unconditionally even when allowIdpOnlySso is true', async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const pubJwk = await exportJWK(publicKey);
    const kid = 'kid-med13-login';
    const jwks = { keys: [{ ...pubJwk, kid, alg: 'RS256', use: 'sig' }] };
    const issuer = 'https://auth.23pass.com';
    const clientId = 'p23oidc_med13';
    const nowSec = Math.floor(Date.now() / 1000);

    const idpOnlyToken = await new SignJWT({
      kyc_verified: false,
      kyc_strength: 'none',
      kyc_lane: 'none',
      sso_authenticated: true,
      sso_provider: 'okta',
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
      .setIssuer(issuer)
      .setSubject('p23_idp_only_med13')
      .setAudience(clientId)
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 600)
      .sign(privateKey);

    // Without minStrength, IdP-only SSO is allowed when allowIdpOnlySso=true
    const allowedNoMin = await verifyPass23LoginIdToken(idpOnlyToken, {
      clientId,
      jwks,
      allowIdpOnlySso: true,
    });
    expect(allowedNoMin.kyc_verified).toBe(false);
    expect(allowedNoMin.sso_authenticated).toBe(true);

    // With minStrength set, IdP-only SSO MUST be rejected instead of bypassing minStrength
    await expect(
      verifyPass23LoginIdToken(idpOnlyToken, {
        clientId,
        jwks,
        allowIdpOnlySso: true,
        minStrength: 'standard',
      }),
    ).rejects.toThrow(/strength/i);

    await expect(
      verifyPass23LoginIdToken(idpOnlyToken, {
        clientId,
        jwks,
        allowIdpOnlySso: true,
        minStrength: 'lite',
      }),
    ).rejects.toThrow(/strength/i);
  });

  it('supports socialProvider URL hints, allowSocialLogin verification, step-up enforcement, and Workers-safe default fetch', async () => {
    const req = await createPass23LoginRequest({
      clientId: 'p23oidc_social',
      redirectUri: 'https://23security.io/api/auth/callback',
      prompt: 'select_account',
      socialProvider: 'github',
    });
    const parsedUrl = new URL(req.authorizeUrl);
    expect(parsedUrl.searchParams.get('social_provider')).toBe('github');
    expect(parsedUrl.searchParams.get('prompt')).toBe('select_account');

    expect(() =>
      buildPass23LoginUrl({
        clientId: 'p23oidc_social',
        redirectUri: 'https://23security.io/api/auth/callback',
        codeChallenge: req.codeChallenge,
        state: req.state,
        socialProvider: 'invalid-provider' as never,
      }),
    ).toThrow(/socialProvider/i);

    const { privateKey, jwks, kid } = await makeTestOidcKeyPair('oidc-social-1');
    const issuer = 'https://auth.23pass.com';
    const clientId = 'p23oidc_social';
    const nowSec = Math.floor(Date.now() / 1000);

    const socialToken = await new SignJWT({
      kyc_verified: false,
      kyc_strength: 'none',
      kyc_lane: 'social_google',
      acr: 'urn:23pass:social:google',
      social_provider: 'google',
      email: 'alice@example.com',
      email_verified: true,
      name: 'Alice Social',
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
      .setIssuer(issuer)
      .setSubject('p23_social_alice')
      .setAudience(clientId)
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 600)
      .sign(privateKey);

    // Rejected by default when allowSocialLogin is omitted/false
    await expect(
      verifyPass23LoginIdToken(socialToken, { clientId, jwks }),
    ).rejects.toThrow(/kyc_verified/i);

    // Accepted when allowSocialLogin=true and exposes social_provider
    const socialClaims = await verifyPass23LoginIdToken(socialToken, {
      clientId,
      jwks,
      allowSocialLogin: true,
    });
    expect(socialClaims.kyc_verified).toBe(false);
    expect(socialClaims.kyc_strength).toBe('none');
    expect(socialClaims.social_provider).toBe('google');
    expect(socialClaims.email).toBe('alice@example.com');
    expect(isPass23KycVerifiedClaims(socialClaims)).toBe(false);
    expect(satisfiesPass23LoginStepUp(socialClaims)).toBe(false);

    // Never weakens minStrength or requireHardwareKey when set alongside allowSocialLogin
    await expect(
      verifyPass23LoginIdToken(socialToken, {
        clientId,
        jwks,
        allowSocialLogin: true,
        minStrength: 'lite',
      }),
    ).rejects.toThrow(/strength/i);

    await expect(
      verifyPass23LoginIdToken(socialToken, {
        clientId,
        jwks,
        allowSocialLogin: true,
        requireHardwareKey: true,
      }),
    ).rejects.toThrow(/hardware_key_verified/i);

    // Unverified social email is rejected even when allowSocialLogin=true
    const unverifiedEmailToken = await new SignJWT({
      kyc_verified: false,
      kyc_strength: 'none',
      kyc_lane: 'social_github',
      social_provider: 'github',
      email: 'unverified@example.com',
      email_verified: false,
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
      .setIssuer(issuer)
      .setSubject('p23_social_unverified')
      .setAudience(clientId)
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 600)
      .sign(privateKey);

    await expect(
      verifyPass23LoginIdToken(unverifiedEmailToken, {
        clientId,
        jwks,
        allowSocialLogin: true,
      }),
    ).rejects.toThrow(/verified email/i);

    // Fallback parsing from kyc_lane / acr when social_provider claim is omitted
    const laneOnlyToken = await new SignJWT({
      kyc_verified: false,
      kyc_strength: 'none',
      kyc_lane: 'social_microsoft',
      email: 'bob@example.com',
      email_verified: true,
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
      .setIssuer(issuer)
      .setSubject('p23_social_ms')
      .setAudience(clientId)
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 600)
      .sign(privateKey);

    const laneClaims = await verifyPass23LoginIdToken(laneOnlyToken, {
      clientId,
      jwks,
      allowSocialLogin: true,
    });
    expect(laneClaims.social_provider).toBe('microsoft');

    // Step-up helper accepts KYC-verified claims and enforces strength + hardware key
    const kycClaims = {
      kyc_verified: true,
      kyc_strength: 'standard' as const,
      hardware_key_verified: false,
    };
    expect(isPass23KycVerifiedClaims(kycClaims)).toBe(true);
    expect(satisfiesPass23LoginStepUp(kycClaims, { minStrength: 'standard' })).toBe(true);
    expect(satisfiesPass23LoginStepUp(kycClaims, { minStrength: 'strong' })).toBe(false);
    expect(satisfiesPass23LoginStepUp(kycClaims, { requireHardwareKey: true })).toBe(false);

    // fetchPass23LoginUserInfo exposes social_provider
    const ui = await fetchPass23LoginUserInfo({
      accessToken: 'at_social_test',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            sub: 'p23_social_alice',
            kyc_verified: false,
            kyc_strength: 'none',
            kyc_lane: 'social_google',
            social_provider: 'google',
            email: 'alice@example.com',
            email_verified: true,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    });
    expect(ui.social_provider).toBe('google');
    expect(ui.kyc_verified).toBe(false);
  });
});
