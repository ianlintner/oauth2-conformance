import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { forgeJwt } from '../src/forge-jwt.js';
import type { HelperContext } from '../src/runner.js';

function ctx(with_: Record<string, unknown>): HelperContext {
  return { send: async () => { throw new Error('no send'); }, scope: new Map<string, string>(), with: with_ } as unknown as HelperContext;
}

const HEADER = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'at+jwt', kid: 'k1' })).toString('base64url');
const PAYLOAD = Buffer.from(JSON.stringify({ iss: 'https://issuer.example', sub: 'alice', aud: 'https://api.example', exp: 9999999999 })).toString('base64url');
const TOKEN = `${HEADER}.${PAYLOAD}.c2lnbmF0dXJl`;

function jwtOf(result: { body?: unknown }): string {
  return String((result.body as { jwt: string }).jwt);
}
function segments(jwt: string): [string, string, string] {
  const [h = '', p = '', s = ''] = jwt.split('.');
  return [h, p, s];
}
function json(segment: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')) as Record<string, unknown>;
}

test('forge-jwt alg_none strips the signature and sets alg none', async () => {
  const jwt = jwtOf(await forgeJwt(ctx({ token: TOKEN, mode: 'alg_none' })));
  const [h, , s] = segments(jwt);
  assert.equal(jwt.split('.').length, 3);
  assert.equal(s, '');
  assert.equal(json(h).alg, 'none');
});

test('forge-jwt hs_with_public_key signs with RSA modulus bytes as HMAC secret', async () => {
  const n = Buffer.from('public-key-modulus').toString('base64url');
  const jwt = jwtOf(await forgeJwt(ctx({
    token: TOKEN, mode: 'hs_with_public_key',
    jwks: { keys: [{ kty: 'RSA', kid: 'k1', n, e: 'AQAB' }] },
  })));
  const [h, p, s] = segments(jwt);
  assert.deepEqual(json(h), { alg: 'HS256', typ: 'at+jwt', kid: 'k1' });
  assert.deepEqual(json(p), json(PAYLOAD));
  assert.equal(s, createHmac('sha256', Buffer.from(n, 'base64url')).update(`${h}.${p}`).digest('base64url'));
});

test('forge-jwt inject_jwk creates an attacker key and signs the claims with it', async () => {
  const jwt = jwtOf(await forgeJwt(ctx({ token: TOKEN, mode: 'inject_jwk' })));
  const header = json(segments(jwt)[0]);
  assert.equal(header.alg, 'RS256');
  assert.ok(header.jwk && (header.jwk as Record<string, unknown>).kty === 'RSA');
  assert.equal((header.jwk as Record<string, unknown>).d, undefined);
});

test('forge-jwt inject_jku and inject_x5u place the attacker URL in the header', async () => {
  for (const [mode, field] of [['inject_jku', 'jku'], ['inject_x5u', 'x5u']] as const) {
    const jwt = jwtOf(await forgeJwt(ctx({ token: TOKEN, mode, url: 'https://attacker.example/jwks' })));
    assert.equal(json(segments(jwt)[0])[field], 'https://attacker.example/jwks');
  }
});

test('forge-jwt typ and claims modes mutate header typ and claims', async () => {
  const asTyp = jwtOf(await forgeJwt(ctx({ token: TOKEN, mode: 'typ', typ: 'JWT' })));
  assert.equal(json(segments(asTyp)[0]).typ, 'JWT');
  const asClaims = jwtOf(await forgeJwt(ctx({ token: TOKEN, mode: 'claims', claims: { iss: 'attacker', aud: 'other' } })));
  const claims = json(segments(asClaims)[1]);
  assert.equal(claims.iss, 'attacker');
  assert.equal(claims.aud, 'other');
  assert.equal(claims.sub, 'alice');
});

test('forge-jwt preserves the original signature segment in typ and claims modes', async () => {
  // Re-encoding an already-base64url signature would lengthen and mangle it,
  // making a SUT reject the JWS as malformed rather than for the changed data.
  const signature = 'c2lnbmF0dXJlLXdpdGgtcGFkZGluZyEh';
  const token = `${HEADER}.${PAYLOAD}.${signature}`;
  for (const mode of ['typ', 'claims'] as const) {
    const jwt = jwtOf(await forgeJwt(ctx({
      token, mode, ...(mode === 'typ' ? { typ: 'JWT' } : { claims: { sub: 'attacker' } }),
    })));
    assert.equal(segments(jwt)[2], signature, `${mode} must keep signature bytes verbatim`);
  }
});

test('forge-jwt fails closed on malformed token or unknown mode', async () => {
  await assert.rejects(() => forgeJwt(ctx({ token: 'bogus', mode: 'alg_none' })), /malformed/i);
  await assert.rejects(() => forgeJwt(ctx({ token: TOKEN, mode: 'unknown' })), /mode/);
});

function ctxWithKeys(with_: Record<string, unknown>, signingKeys: Map<string, string>): HelperContext {
  return { ...ctx(with_), signingKeys } as HelperContext;
}

const EC_PRIV = (() => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = privateKey.export({ format: 'jwk' }) as Record<string, string>;
  return { jwk, secret: Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x ?? '', 'base64url'), Buffer.from(jwk.y ?? '', 'base64url')]) };
})();

test('hs_with_public_key with client_kid bypasses resolveJwks even when jwks is present', async () => {
  const store = new Map<string, string>([[`__signing_key:client-jwt`, JSON.stringify(EC_PRIV.jwk)]]);
  const attackerN = Buffer.from('attacker-modulus').toString('base64url');
  const result = await forgeJwt(ctxWithKeys({
    token: TOKEN, mode: 'hs_with_public_key', client_kid: 'client-jwt',
    jwks: { keys: [{ kty: 'RSA', kid: 'k1', n: attackerN, e: 'AQAB' }] },
  }, store));
  const [h, p, s] = segments(jwtOf(result));
  assert.equal(json(h).kid, 'k1', 'original header kid is preserved');
  assert.equal(s, createHmac('sha256', EC_PRIV.secret).update(`${h}.${p}`).digest('base64url'), 'client key bytes used, not with.jwks');
  assert.equal((result.body as { kid: string }).kid, 'k1');
});

test('hs_with_public_key with a missing client_kid fails closed despite with.jwks', async () => {
  const n = Buffer.from('public-key-modulus').toString('base64url');
  await assert.rejects(
    forgeJwt(ctxWithKeys({ token: TOKEN, mode: 'hs_with_public_key', client_kid: 'missing', jwks: { keys: [{ kty: 'RSA', kid: 'k1', n, e: 'AQAB' }] } }, new Map())),
    /client key 'missing' is not configured/,
  );
});

test('hs_with_public_key without client_kid preserves jwks-only and jwks_uri-only behavior', async () => {
  const n = Buffer.from('public-key-modulus').toString('base64url');
  const direct = await forgeJwt(ctx({ token: TOKEN, mode: 'hs_with_public_key', jwks: { keys: [{ kty: 'RSA', kid: 'k1', n, e: 'AQAB' }] } }));
  const [h, p, s] = segments(jwtOf(direct));
  assert.equal(s, createHmac('sha256', Buffer.from(n, 'base64url')).update(`${h}.${p}`).digest('base64url'));

  const fetched: HelperContext = {
    ...ctx({ token: TOKEN, mode: 'hs_with_public_key', jwks_uri: '/.well-known/jwks.json' }),
    send: async () => ({ status: 200, headers: {}, body: { keys: [{ kty: 'RSA', kid: 'k1', n, e: 'AQAB' }] } }),
  } as unknown as HelperContext;
  const viaUri = await forgeJwt(fetched);
  const [h2, p2, s2] = segments(jwtOf(viaUri));
  assert.equal(s2, createHmac('sha256', Buffer.from(n, 'base64url')).update(`${h2}.${p2}`).digest('base64url'));
});

test('client_kid with an AKP key fails closed (no HS confusion bytes)', async () => {
  const { privateKey } = generateKeyPairSync('ml-dsa-65');
  const jwk = privateKey.export({ format: 'jwk' }) as Record<string, string>;
  jwk.alg = 'ML-DSA-65';
  const store = new Map<string, string>([['__client_key:akp', JSON.stringify({ jwk })]]);
  await assert.rejects(forgeJwt(ctxWithKeys({ token: TOKEN, mode: 'hs_with_public_key', client_kid: 'akp' }, store)), /no usable public key bytes/);
});
