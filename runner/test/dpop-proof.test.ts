import assert from 'node:assert/strict';
import { createHash, createHmac, createPublicKey, verify } from 'node:crypto';
import { test } from 'node:test';
import { dpopProof } from '../src/dpop.js';
import { base64urlDecode, decodeJwtSegments } from '../src/jwt.js';
import type { HelperContext } from '../src/runner.js';

function ctx(withArgs: Record<string, unknown>, scope = new Map<string, string>(), signingKeys = new Map<string, string>()): HelperContext {
  return { with: withArgs, scope, signingKeys, send: async () => ({ status: 0, headers: {} }) } as unknown as HelperContext;
}

async function proofOf(withArgs: Record<string, unknown>, scope = new Map<string, string>(), signingKeys = new Map<string, string>()) {
  const response = await dpopProof(ctx(withArgs, scope, signingKeys));
  assert.equal(response.status, 200);
  const body = response.body as { proof: string; jkt: string };
  return { ...body, ...decodeJwtSegments(body.proof) } as { proof: string; jkt: string; header: Record<string, unknown>; payload: Record<string, unknown> };
}

function publicKey(jwk: Record<string, unknown>) {
  return createPublicKey({ key: jwk as never, format: 'jwk' });
}

function verifyProof(p: { proof: string; header: Record<string, unknown> }, alg: 'ES256' | 'ES384' | 'RS256', jwk?: Record<string, string>): boolean {
  const [h, pl, sig] = p.proof.split('.');
  const key = publicKey(jwk ?? (p.header.jwk as Record<string, unknown>));
  const opts = alg === 'RS256' ? { key } : { key, dsaEncoding: 'ieee-p1363' as const };
  const hash = alg === 'ES384' ? 'sha384' : 'sha256';
  return verify(hash, Buffer.from(`${h}.${pl}`), opts, Buffer.from(sig!, 'base64url'));
}

test('default proof carries typ dpop+jwt, ES256, public jwk and htm/htu/iat/jti', async () => {
  const p = await proofOf({ htm: 'POST', htu: 'http://localhost:8080/oauth/token' });
  assert.equal(p.header.typ, 'dpop+jwt');
  assert.equal(p.header.alg, 'ES256');
  const jwk = p.header.jwk as Record<string, string>;
  assert.equal(jwk.kty, 'EC');
  assert.equal(jwk.d, undefined, 'private key must never be embedded');
  assert.equal(p.payload.htm, 'POST');
  assert.equal(p.payload.htu, 'http://localhost:8080/oauth/token');
  assert.equal(typeof p.payload.jti, 'string');
  assert.ok(Math.abs((p.payload.iat as number) - Date.now() / 1000) < 5);
});

test('signature verifies against the embedded jwk', async () => {
  const p = await proofOf({ htm: 'GET', htu: 'http://x/y' });
  assert.ok(verifyProof(p, 'ES256'));
});

test('jkt is the RFC 7638 thumbprint of the embedded jwk', async () => {
  const p = await proofOf({ htm: 'GET', htu: 'http://x/y' });
  const j = p.header.jwk as Record<string, string>;
  assert.equal(p.jkt, createHash('sha256').update(JSON.stringify({ crv: j.crv, kty: j.kty, x: j.x, y: j.y })).digest('base64url'));
});

test('named key is reused across calls; distinct names give distinct keys', async () => {
  const scope = new Map<string, string>();
  const signingKeys = new Map<string, string>();
  const a1 = await proofOf({ htm: 'GET', htu: 'u', key: 'a' }, scope, signingKeys);
  const a2 = await proofOf({ htm: 'GET', htu: 'u', key: 'a' }, scope, signingKeys);
  const b = await proofOf({ htm: 'GET', htu: 'u', key: 'b' }, scope, signingKeys);
  assert.equal(a1.jkt, a2.jkt);
  assert.notEqual(a1.jkt, b.jkt);
  assert.notEqual(a1.payload.jti, a2.payload.jti, 'each proof gets a fresh jti');
  assert.ok([...signingKeys.keys()].every((k) => k.startsWith('__dpop_key:')), 'legacy ES256 slot preserved');
});

test('ath is the base64url SHA-256 of the access token variable', async () => {
  const scope = new Map([['at', 'token-value']]);
  const p = await proofOf({ htm: 'GET', htu: 'u', ath_token: '{{at}}' }, scope);
  assert.equal(p.payload.ath, createHash('sha256').update('token-value').digest('base64url'));
  const q = await proofOf({ htm: 'GET', htu: 'u', ath: 'literal-ath' });
  assert.equal(q.payload.ath, 'literal-ath');
});

test('overrides: typ, htm, iat_offset, nonce, jti, alg-free omit list', async () => {
  const scope = new Map([['n', 'nonce-1']]);
  const p = await proofOf({ htm: 'GET', htu: 'u', typ: 'JWT', iat_offset: -3600, nonce: '{{n}}', jti: 'fixed', omit: ['htm'] }, scope);
  assert.equal(p.header.typ, 'JWT');
  assert.equal(p.payload.htm, undefined);
  assert.equal(p.payload.nonce, 'nonce-1');
  assert.equal(p.payload.jti, 'fixed');
  assert.ok(Math.abs((p.payload.iat as number) - (Date.now() / 1000 - 3600)) < 5);
});

test('omit jti drops the claim; omit htm/htu needs no dummy claim', async () => {
  const p = await proofOf({ htm: 'GET', htu: 'u', omit: ['jti'] });
  assert.equal(p.payload.jti, undefined);
  const q = await proofOf({ omit: ['htm', 'htu'] });
  assert.equal(q.payload.htm, undefined);
  assert.equal(q.payload.htu, undefined);
});

test('tampered signature produces a syntactically valid proof that does not verify', async () => {
  const p = await proofOf({ htm: 'GET', htu: 'u', tamper_signature: true });
  assert.equal(verifyProof(p, 'ES256'), false);
  const q = await proofOf({ htm: 'GET', htu: 'u', tamper: 'bad_sig' });
  assert.equal(verifyProof(q, 'ES256'), false);
});

test('symmetric alg override changes only the header: proof still verifies with the ES256 key', async () => {
  const a = await proofOf({ htm: 'GET', htu: 'u', alg: 'HS256' });
  assert.equal(a.header.alg, 'HS256');
  assert.ok(verifyProof(a, 'ES256'), 'the ES256 key still signs the proof when only alg is overridden');
  const b = await proofOf({ htm: 'GET', htu: 'u', private_jwk: true });
  assert.ok((b.header.jwk as Record<string, string>).d, 'private member d present');
});

test('rejects missing htm/htu and unknown omit entries', async () => {
  await assert.rejects(dpopProof(ctx({ htu: 'u' })), /with\.htm/);
  await assert.rejects(dpopProof(ctx({ htm: 'GET' })), /with\.htu/);
  await assert.rejects(dpopProof(ctx({ htm: 'GET', htu: 'u', omit: ['nope'] })), /omit/);
  await assert.rejects(dpopProof(ctx({ htm: 'GET', htu: 'u', tamper: 'nope' })), /with\.tamper/);
});

test('the DPoP private key lives in the signing-key store, never the scenario scope', async () => {
  const scope = new Map<string, string>();
  const signingKeys = new Map<string, string>();
  await proofOf({ htm: 'GET', htu: 'u', key: 'leak-check' }, scope, signingKeys);
  for (const [key, value] of scope.entries()) {
    assert.doesNotMatch(key, /__dpop_key:/, 'private key slot must never be in scope');
    assert.doesNotMatch(value, /"d"/, 'no JWK private member may be in scope');
  }
  assert.equal(scope.size, 0, 'the scenario scope stays empty after signing a proof');
  assert.ok([...signingKeys.keys()].some((k) => k.startsWith('__dpop_key:')), 'the private key is in the signing-key store');
});

test('a context without the signing-key store fails closed', async () => {
  await assert.rejects(dpopProof({ with: { htm: 'GET', htu: 'u' }, scope: new Map(), send: async () => ({ status: 0, headers: {} }) } as unknown as HelperContext), /signing-key store/);
});

test('proof segments are valid base64url JSON', async () => {
  const p = await proofOf({ htm: 'GET', htu: 'u' });
  JSON.parse(base64urlDecode(p.proof.split('.')[0]!));
});

test('ES384 and RS256 sign with their own families and RFC 7638 thumbprints', async () => {
  for (const alg of ['ES384', 'RS256'] as const) {
    const store = new Map<string, string>();
    const p = await proofOf({ htm: 'GET', htu: 'u', alg, key: 'multi' }, new Map(), store);
    assert.equal(p.header.alg, alg);
    assert.ok(verifyProof(p, alg), `${alg} signature must verify`);
    const jwk = p.header.jwk as Record<string, string>;
    const canon = alg === 'RS256'
      ? { e: jwk.e, kty: jwk.kty, n: jwk.n }
      : { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
    assert.equal(p.jkt, createHash('sha256').update(JSON.stringify(canon)).digest('base64url'));
    assert.ok([...store.keys()].some((k) => k === `__dpop_key:${alg}:multi`));
    const q = await proofOf({ htm: 'GET', htu: 'u', alg, key: 'multi' }, new Map(), store);
    assert.equal(p.jkt, q.jkt, 'named key is reused per family');
  }
});

test('alg_none emits an empty third segment; missing_jwk omits the header claim', async () => {
  const none = await proofOf({ htm: 'GET', htu: 'u', tamper: 'alg_none' });
  assert.equal(none.header.alg, 'none');
  assert.match(none.proof, /\.$/);
  assert.equal(none.proof.split('.')[2], '');
  const store = new Map<string, string>();
  const known = await proofOf({ htm: 'GET', htu: 'u', key: 'no-jwk' }, new Map(), store);
  const missing = await proofOf({ htm: 'GET', htu: 'u', key: 'no-jwk', tamper: 'missing_jwk' }, new Map(), store);
  assert.equal(missing.header.jwk, undefined);
  assert.ok(verifyProof(missing, 'ES256', known.header.jwk as Record<string, string>), 'missing_jwk keeps a valid signature');
});

test('alg_none with tamper_signature emits a corrupted nonempty signature, not a silently ignored flag', async () => {
  const plain = await proofOf({ htm: 'GET', htu: 'u', tamper: 'alg_none' });
  assert.equal(plain.proof.split('.')[2], '');
  const tampered = await proofOf({ htm: 'GET', htu: 'u', tamper: 'alg_none', tamper_signature: true });
  assert.equal(tampered.header.alg, 'none');
  assert.notEqual(tampered.proof.split('.')[2], '', 'the tamper must be observable');
});

test('hs256_with_pub uses a real HMAC over the exact public-key bytes', async () => {
  const p = await proofOf({ htm: 'GET', htu: 'u', tamper: 'hs256_with_pub' });
  assert.equal(p.header.alg, 'HS256');
  const jwk = p.header.jwk as Record<string, string>;
  const secret = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x ?? '', 'base64url'), Buffer.from(jwk.y ?? '', 'base64url')]);
  const [h, pl, sig] = p.proof.split('.');
  assert.equal(sig, createHmac('sha256', secret).update(`${h}.${pl}`).digest('base64url'));
  assert.equal(verifyProof(p, 'ES256'), false, 'the EC public key cannot verify an HMAC');
  // A second, recognized signing family would fabricate a two-mutation proof.
  for (const alg of ['ES384', 'RS256'] as const) {
    await assert.rejects(dpopProof(ctx({ htm: 'GET', htu: 'u', alg, tamper: 'hs256_with_pub' })), /cannot be combined/);
  }
});

test('tamper precedence: tamper overrides legacy alg and tamper_signature', async () => {
  const p = await proofOf({ htm: 'GET', htu: 'u', alg: 'HS256', tamper: 'bad_sig' });
  assert.equal(p.header.alg, 'HS256');
  assert.equal(verifyProof(p, 'ES256'), false);
  const store = new Map<string, string>();
  const known = await proofOf({ htm: 'GET', htu: 'u', key: 'precedence' }, new Map(), store);
  const q = await proofOf({ htm: 'GET', htu: 'u', key: 'precedence', tamper_signature: true, tamper: 'missing_jwk' }, new Map(), store);
  assert.ok(verifyProof(q, 'ES256', known.header.jwk as Record<string, string>), 'missing_jwk does not flip the signature');
});
