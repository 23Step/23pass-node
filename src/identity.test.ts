import { describe, expect, it } from 'vitest';
import {
  cancelIdentitySession,
  createIdentitySession,
  getIdentitySession,
  listIdentitySessions,
  redactIdentitySession,
  verify23PassWebhookSignature,
} from './identity.js';

async function computeHmacHeader(rawBody: string, secret: string, ts: number): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = await crypto.subtle.sign('HMAC', key, enc.encode(`${ts}.${rawBody}`));
  const hex = Array.from(new Uint8Array(mac))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `t=${ts},v1=${hex}`;
}

describe('@23pass/node — 23Pass Identity API & Webhook helpers', () => {
  it('creates, retrieves, lists, cancels, and redacts Identity Sessions via REST', async () => {
    const calls: Array<{ url: string; method: string; auth: string; body?: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const headers = (init?.headers ?? {}) as Record<string, string>;
      calls.push({
        url,
        method: init?.method ?? 'GET',
        auth: headers.Authorization ?? '',
        body: typeof init?.body === 'string' ? init.body : undefined,
      });
      if (url.endsWith('/api/v1/identity/sessions') && init?.method === 'GET') {
        return new Response(JSON.stringify({ sessions: [{ id: 'ids_01' }], quota: {} }), {
          status: 200,
        });
      }
      return new Response(
        JSON.stringify({
          id: 'ids_01',
          object: 'identity.verification_session',
          status: url.endsWith('/cancel') ? 'canceled' : 'requires_input',
          client_secret: 'ids_sec_abc',
          url: 'https://auth.23pass.com/id/ids_01?client_secret=ids_sec_abc',
        }),
        { status: 200 },
      );
    };

    const created = await createIdentitySession({
      secretKey: 'sk_live_test_123456',
      type: 'age_check',
      minAge: 21,
      expectedPairwiseSub: 'p23id_0123456789abcdef0123456789ab',
      returnUrl: 'https://app.example.com.au/done',
      options: { allow_returning_passkey: true },
      apiOrigin: 'https://app.23pass.com.au',
      fetchImpl: mockFetch,
    });
    expect(created.id).toBe('ids_01');
    expect(calls[0]!.method).toBe('POST');
    expect(calls[0]!.auth).toBe('Bearer sk_live_test_123456');
    expect(JSON.parse(calls[0]!.body!)).toMatchObject({
      type: 'age_check',
      min_age: 21,
      expected_pairwise_sub: 'p23id_0123456789abcdef0123456789ab',
      return_url: 'https://app.example.com.au/done',
      options: { allow_returning_passkey: true },
    });

    await getIdentitySession({
      secretKey: 'sk_live_test_123456',
      sessionId: 'ids_01',
      fetchImpl: mockFetch,
    });
    await listIdentitySessions({
      secretKey: 'sk_live_test_123456',
      fetchImpl: mockFetch,
    });
    const canceled = await cancelIdentitySession({
      secretKey: 'sk_live_test_123456',
      sessionId: 'ids_01',
      fetchImpl: mockFetch,
    });
    expect(canceled.status).toBe('canceled');
    await redactIdentitySession({
      secretKey: 'sk_live_test_123456',
      sessionId: 'ids_01',
      fetchImpl: mockFetch,
    });
    expect(calls).toHaveLength(5);
  });

  it('verifies valid HMAC-SHA256 X-23Pass-Signature headers and rejects tampering or replays', async () => {
    const rawBody = JSON.stringify({ id: 'evt_id_1', type: 'identity.session.verified' });
    const secret = 'whsec_23p_test_secret_value';
    const now = 1_765_000_000;
    const sig = await computeHmacHeader(rawBody, secret, now);

    const ok = await verify23PassWebhookSignature({
      rawBody,
      signatureHeader: sig,
      webhookSecret: secret,
      nowUnixSeconds: now + 15,
    });
    expect(ok).toEqual({ valid: true, timestamp: now });

    const tampered = await verify23PassWebhookSignature({
      rawBody: rawBody + ' ',
      signatureHeader: sig,
      webhookSecret: secret,
      nowUnixSeconds: now + 15,
    });
    expect(tampered.valid).toBe(false);
    expect(tampered.reason).toBe('signature_mismatch');

    const stale = await verify23PassWebhookSignature({
      rawBody,
      signatureHeader: sig,
      webhookSecret: secret,
      nowUnixSeconds: now + 600,
    });
    expect(stale.valid).toBe(false);
    expect(stale.reason).toBe('timestamp_out_of_tolerance');

    // LOW-13: Cap v1= signature parts at 8 (9th valid signature is ignored to bound work)
    const validHex = sig.split('v1=')[1]!;
    const decoyHex = '0'.repeat(64);
    const eightDecoysThenValid = `t=${now},${Array.from({ length: 8 }, () => `v1=${decoyHex}`).join(',')},v1=${validHex}`;
    const cappedRes = await verify23PassWebhookSignature({
      rawBody,
      signatureHeader: eightDecoysThenValid,
      webhookSecret: secret,
      nowUnixSeconds: now + 15,
    });
    expect(cappedRes.valid).toBe(false);
    expect(cappedRes.reason).toBe('signature_mismatch');

    const sevenDecoysThenValid = `t=${now},${Array.from({ length: 7 }, () => `v1=${decoyHex}`).join(',')},v1=${validHex}`;
    const withinCapRes = await verify23PassWebhookSignature({
      rawBody,
      signatureHeader: sevenDecoysThenValid,
      webhookSecret: secret,
      nowUnixSeconds: now + 15,
    });
    expect(withinCapRes.valid).toBe(true);
  });

  it('rejects insecure or credential-bearing apiOrigin URLs and normalizes trailing slashes linearly', async () => {
    const mockFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ id: 'ids_02', status: 'requires_input' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });

    await expect(
      getIdentitySession({
        secretKey: 'sk_live_test_123456',
        sessionId: 'ids_02',
        apiOrigin: 'http://evil.example.com',
        fetchImpl: mockFetch,
      }),
    ).rejects.toThrow(/https:\/\//);

    await expect(
      getIdentitySession({
        secretKey: 'sk_live_test_123456',
        sessionId: 'ids_02',
        apiOrigin: 'https://user:pass@app.23pass.com.au',
        fetchImpl: mockFetch,
      }),
    ).rejects.toThrow(/embedded credentials/);

    const started = performance.now();
    await getIdentitySession({
      secretKey: 'sk_live_test_123456',
      sessionId: 'ids_02',
      apiOrigin: `https://app.23pass.com.au${'/'.repeat(50_000)}`,
      fetchImpl: mockFetch,
    });
    expect(performance.now() - started).toBeLessThan(250);
  });
});
