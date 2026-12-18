import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { test } from 'node:test';
import { clientAssertion } from '../src/client-assertion.js';
import { requestObject } from '../src/request-object.js';
import { decodeJwtSegments } from '../src/jwt.js';
import type { HelperContext } from '../src/runner.js';

function ctx(withArgs: Record<string, unknown>, keys = new Map<string, string>()): HelperContext {
  return {
    with: withArgs,
    scope: new Map<string, string>(),
    signingKeys: keys,
    send: async () => ({ status: 0, headers: {} }),
  } as unknown as HelperContext;
}

async function assertionOf(withArgs: Record<string, unknown>, keys = new Map<string, string>()) {
  const response = await clientAssertion(ctx(withArgs, keys));
  assert.equal(response.status, 200);
  const body = response.body as { assertion: string; kid: string; jwk: Record<string, string> };
  return { ...body, ...decodeJwtSegments(body.assertion) } as {
    assertion: string;
    kid: string;
    jwk: Record<string, string>;
    header: Record<string, unknown>;
    payload: Record<string, unknown>;
  };
}

async function requestOf(withArgs: Record<string, unknown>, keys = new Map<string, string>()) {
  const response = await requestObject(ctx(withArgs, keys));
  assert.equal(response.status, 200);
  const body = response.body as { request: string; kid: string; jwk: Record<string, string> };
  return { ...body, ...decodeJwtSegments(body.request) } as {
    request: string;
    kid: string;
    jwk: Record<string, string>;
    header: Record<string, unknown>;
    payload: Record<string, unknown>;
  };
}

test('a client assertion carries iss/sub/aud/exp/jti and no private key', async () => {
  const a = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'http://localhost:8080/oauth/token', jti: 'j-1' });
  assert.equal(a.header.alg, 'ES256');
  assert.equal(a.header.typ, 'JWT');
  assert.equal(a.payload.iss, 'client-a');
  assert.equal(a.payload.sub, 'client-a');
  assert.equal(a.payload.aud, 'http://localhost:8080/oauth/token');
  assert.equal(a.payload.jti, 'j-1');
  assert.equal(a.payload.exp, undefined, 'exp defaults absent unless requested');
  assert.equal(typeof a.payload.iat, 'number');
  assert.equal((a.jwk as Record<string, unknown>).d, undefined, 'private key must never be embedded');
});

test('an assertion carries kid in the protected header and embeds jwk only on opt-in', async () => {
  const a = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u' });
  assert.equal(a.header.kid, 'client-assertion');
  assert.equal(a.header.jwk, undefined, 'RFC 8725 §3.10: no embedded jwk by default');
  assert.equal((a.jwk as Record<string, unknown>).d, undefined, 'private key must never be embedded in the body');
  const withJwk = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', embed_jwk: true });
  assert.deepEqual(withJwk.header.jwk, withJwk.jwk);
  assert.equal((withJwk.header.jwk as Record<string, unknown>).d, undefined);
});

test('an assertion signature verifies against its public jwk', async () => {
  const a = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u' });
  const [h, pl, sig] = a.assertion.split('.');
  const key = createPublicKey({ key: a.jwk as never, format: 'jwk' });
  assert.ok(verify('sha256', Buffer.from(`${h}.${pl}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig!, 'base64url')));
});

test('a named key is reused so the SUT can pin the same kid across calls', async () => {
  const keys = new Map<string, string>();
  const a1 = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', kid: 'k1' }, keys);
  const a2 = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', kid: 'k1' }, keys);
  assert.equal(a1.kid, 'k1');
  assert.equal(a1.kid, a2.kid);
  assert.equal(a1.jwk.x, a2.jwk.x);
});

test('exp and deliberate expiry are forwarded', async () => {
  const a = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', exp: 3600 });
  assert.ok(Math.abs((a.payload.exp as number) - (Math.floor(Date.now() / 1000) + 3600)) < 5);
});

test('tamper: bad_sig produces a signature that does not verify', async () => {
  const a = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', tamper: 'bad_sig' });
  const [h, pl, sig] = a.assertion.split('.');
  const key = createPublicKey({ key: a.jwk as never, format: 'jwk' });
  assert.equal(verify('sha256', Buffer.from(`${h}.${pl}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig!, 'base64url')), false);
});

test('tamper: alg_none drops the signature and sets alg to none', async () => {
  const a = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', tamper: 'alg_none' });
  assert.equal(a.header.alg, 'none');
  assert.equal(a.assertion.split('.').length, 3, 'still compact (empty signature segment)');
  assert.equal(a.assertion.endsWith('.'), true);
  const explicit = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', alg: 'none', embed_jwk: true });
  assert.equal(explicit.header.alg, 'none');
  assert.equal(explicit.header.jwk, undefined, 'alg:none never embeds a jwk');
  assert.equal(explicit.assertion.endsWith('.'), true);
});

test('omit drops a named claim', async () => {
  const a = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', omit: ['exp', 'jti'] });
  assert.equal(a.payload.jti, undefined);
});

test('an AKP (ML-DSA) client assertion signs with ML-DSA and publishes an AKP public JWK', async () => {
  const a = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', key_kty: 'AKP' });
  assert.equal(a.header.alg, 'ML-DSA-65');
  assert.equal(a.jwk.kty, 'AKP');
  assert.deepEqual(Object.keys(a.jwk), ['kty', 'alg', 'pub'], 'public JWK is a strict {kty,alg,pub} subset');
  assert.equal(a.jwk.alg, 'ML-DSA-65');
  assert.equal((a.jwk as Record<string, unknown>).priv, undefined, 'no private key material');
  assert.equal((a.jwk as Record<string, unknown>).d, undefined);
  // The ML-DSA-65 signature is exactly 3309 raw bytes (RFC 9964 Table 1).
  assert.equal(Buffer.from(a.assertion.split('.')[2]!, 'base64url').length, 3309);
});

test('the run-wide signing-key store supplies the same named ML-DSA key across assertions', async () => {
  // A single run-wide store (HelperContext.signingKeys) must mint one ML-DSA
  // key per (kid, alg) slot and reuse it: the private half never leaks, only
  // the public JWK is published, and two assertions with the same kid agree.
  const keys = new Map<string, string>();
  const a1 = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', key_kty: 'AKP', kid: 'pq-1' }, keys);
  const a2 = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', key_kty: 'AKP', kid: 'pq-1' }, keys);
  assert.equal(a1.jwk.pub, a2.jwk.pub, 'same kid + same alg reuses the ML-DSA key');
  assert.equal(a1.jwk.kty, 'AKP');
  assert.equal((a1.jwk as Record<string, unknown>).priv, undefined);
  // A different kid is a different key slot (still a valid AKP key).
  const a3 = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', key_kty: 'AKP', kid: 'pq-2' }, keys);
  assert.notEqual(a3.jwk.pub, a1.jwk.pub, 'a different kid is a different key');
});

test('an AKP assertion requires an ML-DSA alg (defaults to ML-DSA-65)', async () => {
  await assert.rejects(
    clientAssertion(ctx({ iss: 'c', sub: 'c', aud: 'u', key_kty: 'AKP', alg: 'ES256' })),
    /with\.alg for key_kty AKP must be one of/,
  );
  const a = await assertionOf({ iss: 'c', sub: 'c', aud: 'u', key_kty: 'AKP', alg: 'ML-DSA-44' });
  assert.equal(a.header.alg, 'ML-DSA-44');
  assert.equal(a.jwk.alg, 'ML-DSA-44');
});

test('tamper: wrong_sig_length truncates the signature and fails verify-jws on any key type', async () => {
  for (const key_kty of ['EC', 'AKP']) {
    const a = await assertionOf({ iss: 'client-a', sub: 'client-a', aud: 'u', key_kty, tamper: 'wrong_sig_length' });
    const [h, pl, sig] = a.assertion.split('.');
    const raw = Buffer.from(sig!, 'base64url');
    const expectedFull = key_kty === 'AKP' ? 3309 : 64; // ES256 (IEEE P-1363) is 64 bytes
    assert.ok(raw.length < expectedFull, `wrong_sig_length must shorten the ${key_kty} signature (got ${raw.length})`);
    assert.ok(raw.length >= 1, 'at least one byte remains');
    // A shortened signature must not verify against the published public key.
    const key = createPublicKey({ key: a.jwk as never, format: 'jwk' });
    const alg = a.header.alg as string;
    assert.equal(verify(alg === 'ML-DSA-65' ? null : 'sha256', Buffer.from(`${h}.${pl}`), alg === 'ML-DSA-65' ? key : { key, dsaEncoding: 'ieee-p1363' as const }, raw), false);
  }
});

test('rejects unknown tamper and omit entries', async () => {
  await assert.rejects(clientAssertion(ctx({ iss: 'c', sub: 'c', aud: 'u', tamper: 'nope' })), /tamper/);
  await assert.rejects(clientAssertion(ctx({ iss: 'c', sub: 'c', aud: 'u', omit: ['nope'] })), /omit/);
});

test('a request object carries iss/aud/client_id plus authorization parameters', async () => {
  const r = await requestOf({ client_id: 'client-a', aud: 'http://localhost:8080', redirect_uri: 'https://client.example/callback', response_type: 'code', scope: 'read', state: 's1' });
  assert.equal(r.header.alg, 'ES256');
  assert.equal(r.header.typ, 'oauth-authz-req+jwt');
  assert.equal(r.payload.iss, 'client-a');
  assert.equal(r.payload.aud, 'http://localhost:8080');
  assert.equal(r.payload.client_id, 'client-a');
  assert.equal(r.payload.redirect_uri, 'https://client.example/callback');
  assert.equal(r.payload.response_type, 'code');
  assert.equal(r.payload.scope, 'read');
  assert.equal(r.payload.state, 's1');
});

test('authorization_details (RAR) are carried verbatim into the request object', async () => {
  const details = [{ type: 'payment_initiation', actions: ['initiate'] }];
  const r = await requestOf({ client_id: 'client-a', aud: 'u', authorization_details: JSON.stringify(details) });
  assert.deepEqual(r.payload.authorization_details, details);
});

test('a request object signature verifies', async () => {
  const r = await requestOf({ client_id: 'client-a', aud: 'u' });
  const [h, pl, sig] = r.request.split('.');
  const key = createPublicKey({ key: r.jwk as never, format: 'jwk' });
  assert.ok(verify('sha256', Buffer.from(`${h}.${pl}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig!, 'base64url')));
});

test('request object supports alg_none tampering and bad signatures', async () => {
  const none = await requestOf({ client_id: 'client-a', aud: 'u', tamper: 'alg_none' });
  assert.equal(none.header.alg, 'none');
  const bad = await requestOf({ client_id: 'client-a', aud: 'u', tamper: 'bad_sig' });
  const [h, pl, sig] = bad.request.split('.');
  const key = createPublicKey({ key: bad.jwk as never, format: 'jwk' });
  assert.equal(verify('sha256', Buffer.from(`${h}.${pl}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig!, 'base64url')), false);
});

test('request object requires a client_id', async () => {
  await assert.rejects(requestObject(ctx({ aud: 'u' })), /client_id/);
});

test('a request object carries kid but no header jwk by default', async () => {
  const r = await requestOf({ client_id: 'client-a', aud: 'u' });
  assert.equal(r.header.kid, 'request-object');
  assert.equal(r.header.jwk, undefined);
  const embedded = await requestOf({ client_id: 'client-a', aud: 'u', embed_jwk: true });
  assert.deepEqual(embedded.header.jwk, embedded.jwk);
});

test('request object exp is a relative offset: default +300, zero === iat, negative is expired', async () => {
  const base = await requestOf({ client_id: 'client-a', aud: 'u' });
  assert.ok(Math.abs((base.payload.exp as number) - ((base.payload.iat as number) + 300)) <= 1);
  const zero = await requestOf({ client_id: 'client-a', aud: 'u', exp: 0 });
  assert.equal(zero.payload.exp, zero.payload.iat, 'with.exp: 0 means exp === iat');
  const expired = await requestOf({ client_id: 'client-a', aud: 'u', exp: -60 });
  assert.equal((expired.payload.exp as number) - (expired.payload.iat as number), -60);
  for (const exp of ['300', null, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(requestObject(ctx({ client_id: 'client-a', exp })), /with\.exp must be a finite number/);
  }
});

test('request object honors sub, nonce, aud and context.baseUrl', async () => {
  const r = await requestOf({ client_id: 'client-a', sub: 'other', nonce: 'n-1', aud: 'https://as.example/authorize' });
  assert.equal(r.payload.sub, 'other');
  assert.equal(r.payload.nonce, 'n-1');
  assert.equal(r.payload.aud, 'https://as.example/authorize');
  const baseCtx = { ...ctx({ client_id: 'client-a' }), baseUrl: 'https://sut.example' };
  const fallback = await requestObject(baseCtx);
  const payload = JSON.parse(Buffer.from(String((fallback.body as { request: string }).request).split('.')[1] ?? '', 'base64url').toString()) as Record<string, unknown>;
  assert.equal(payload.aud, 'https://sut.example');
});

test('require_configured fails closed for missing or mismatched configured keys', async () => {
  await assert.rejects(clientAssertion(ctx({ iss: 'c', sub: 'c', aud: 'u', require_configured: true })), /configured client key/);
  await assert.rejects(requestObject(ctx({ client_id: 'c', require_configured: true })), /configured client key/);
  await assert.rejects(clientAssertion(ctx({ iss: 'c', sub: 'c', aud: 'u', ephemeral: true, require_configured: true })), /cannot both be true/);
  await assert.rejects(clientAssertion(ctx({ iss: 'c', sub: 'c', aud: 'u', embed_jwk: 'yes' })), /with\.embed_jwk must be a boolean/);
});

test('an explicit key_kty mismatch signs with the real key alg and keeps the header alg', async () => {
  const a = await assertionOf({ iss: 'c', sub: 'c', aud: 'u', alg: 'ES256', key_kty: 'RSA' });
  assert.equal(a.header.alg, 'ES256');
  assert.equal(a.header.jwk, undefined);
  assert.equal(a.jwk.kty, 'RSA');
  const raw = Buffer.from(a.assertion.split('.')[2] ?? '', 'base64url');
  assert.equal(raw.length, 256, 'signature was made with the RSA key (RS256), not ES256');
  await assert.rejects(clientAssertion(ctx({ iss: 'c', sub: 'c', aud: 'u', key_kty: 'AKP', alg: 'ES256', tamper: 'alg_none' })), /with\.alg for key_kty AKP must be one of/);
});