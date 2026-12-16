/**
 * `verify-jws` helper: compact JWS verification against a JWKS fetched through
 * the step engine's `send`. Fails closed (throws) on every failure mode.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { verifyJws } from '../src/verify-jws.js';
import { captureValue, type ActualResponse } from '../src/compare.js';
import { toActualResponse } from '../src/http.js';
import type { HelperContext } from '../src/runner.js';

const b64 = (value: Buffer | string): string => Buffer.from(value).toString('base64url');

function makeJws(header: Record<string, unknown>, payload: Record<string, unknown>, key: KeyObject | undefined, alg: 'RS256' | 'ES256' | 'EdDSA' | 'ML-DSA-65'): string {
  const signingInput = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(payload))}`;
  const signature =
    alg === 'RS256' ? sign('sha256', Buffer.from(signingInput), key!)
    : alg === 'ES256' ? sign('sha256', Buffer.from(signingInput), { key: key!, dsaEncoding: 'ieee-p1363' })
    : sign(null, Buffer.from(signingInput), key!);
  return `${signingInput}.${b64(signature)}`;
}

function context(token: string, jwks: unknown, withExtra: Record<string, unknown> = {}, jwksStatus = 200): { ctx: HelperContext; requests: string[] } {
  const requests: string[] = [];
  const ctx: HelperContext = {
    send: async (request) => {
      requests.push(request.url);
      return { status: jwksStatus, headers: { 'content-type': 'application/json' }, body: jwks } as ActualResponse;
    },
    scope: new Map([['jws', token]]),
    with: { token: '{{jws}}', jwks_uri: '/.well-known/jwks.json', ...withExtra },
  };
  return { ctx, requests };
}

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const rsaJwk = { ...rsa.publicKey.export({ format: 'jwk' }), kid: 'rsa-1', alg: 'RS256', use: 'sig' };
const claims = { iss: 'http://localhost:8080', aud: 'client-a', iat: 1, token_introspection: { active: true } };
const goodHeader = { alg: 'RS256', typ: 'token-introspection+jwt', kid: 'rsa-1' };

test('valid RS256 signature passes and reports alg/kid/typ', async () => {
  const token = makeJws(goodHeader, claims, rsa.privateKey, 'RS256');
  const { ctx, requests } = context(token, { keys: [rsaJwk] });
  const result = await verifyJws(ctx);
  assert.equal(result.status, 200);
  assert.deepEqual(result.body, { verified: true, alg: 'RS256', kid: 'rsa-1', typ: 'token-introspection+jwt' });
  assert.deepEqual(requests, ['/.well-known/jwks.json']);
});

test('valid ES256 and EdDSA signatures pass', async () => {
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const ecJwk = { ...ec.publicKey.export({ format: 'jwk' }), kid: 'ec-1' };
  const t1 = makeJws({ alg: 'ES256', typ: 'token-introspection+jwt', kid: 'ec-1' }, claims, ec.privateKey, 'ES256');
  assert.equal((await verifyJws(context(t1, { keys: [ecJwk] }).ctx)).status, 200);
  const ed = generateKeyPairSync('ed25519');
  const edJwk = { ...ed.publicKey.export({ format: 'jwk' }), kid: 'ed-1' };
  const t2 = makeJws({ alg: 'EdDSA', typ: 'token-introspection+jwt', kid: 'ed-1' }, claims, ed.privateKey, 'EdDSA');
  assert.equal((await verifyJws(context(t2, { keys: [edJwk] }).ctx)).status, 200);
});

test('token without kid verifies against a single compatible JWK; require_kid rejects it', async () => {
  const token = makeJws({ alg: 'RS256', typ: 'token-introspection+jwt' }, claims, rsa.privateKey, 'RS256');
  assert.equal((await verifyJws(context(token, { keys: [rsaJwk] }).ctx)).status, 200);
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }, { require_kid: true }).ctx), /kid/);
});

test('tampered payload fails signature verification', async () => {
  const token = makeJws(goodHeader, claims, rsa.privateKey, 'RS256');
  const [h, , s] = token.split('.');
  const forged = `${h}.${b64(JSON.stringify({ ...claims, aud: 'attacker' }))}.${s}`;
  await assert.rejects(verifyJws(context(forged, { keys: [rsaJwk] }).ctx), /signature verification failed/);
});

test('unknown kid fails', async () => {
  const token = makeJws({ ...goodHeader, kid: 'nope' }, claims, rsa.privateKey, 'RS256');
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }).ctx), /no JWK with kid "nope"/);
});

test('empty JWKS fails', async () => {
  const token = makeJws(goodHeader, claims, rsa.privateKey, 'RS256');
  await assert.rejects(verifyJws(context(token, { keys: [] }).ctx), /no JWK/);
});

test('alg none is rejected even with an empty signature', async () => {
  const token = `${b64(JSON.stringify({ alg: 'none', typ: 'token-introspection+jwt' }))}.${b64(JSON.stringify(claims))}.`;
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }).ctx), /alg "none"/);
  const upper = `${b64(JSON.stringify({ alg: 'NoNe', typ: 'token-introspection+jwt' }))}.${b64(JSON.stringify(claims))}.`;
  await assert.rejects(verifyJws(context(upper, { keys: [rsaJwk] }).ctx), /alg "none"/);
});

test('HS256 is explicitly unverifiable from a public JWKS', async () => {
  const signingInput = `${b64(JSON.stringify({ alg: 'HS256', typ: 'token-introspection+jwt' }))}.${b64(JSON.stringify(claims))}`;
  const token = `${signingInput}.${b64(createHmac('sha256', 'shared').update(signingInput).digest())}`;
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }).ctx), /symmetric.*cannot be verified from a public JWKS/);
});

test('alg mismatch between token and JWK fails', async () => {
  const token = makeJws({ alg: 'ES256', typ: 'token-introspection+jwt', kid: 'rsa-1' }, claims, rsa.privateKey, 'RS256');
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }).ctx), /not compatible/);
});

test('JWK alg that disagrees with the header alg fails', async () => {
  const token = makeJws(goodHeader, claims, rsa.privateKey, 'RS256');
  await assert.rejects(verifyJws(context(token, { keys: [{ ...rsaJwk, alg: 'PS256' }] }).ctx), /not compatible/);
});

test('alg outside the allow-list fails', async () => {
  const token = makeJws(goodHeader, claims, rsa.privateKey, 'RS256');
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }, { algs: ['ES256'] }).ctx), /not in the allowed algs/);
});

test('expected_typ mismatch fails; default is token-introspection+jwt; override works', async () => {
  const token = makeJws({ ...goodHeader, typ: 'JWT' }, claims, rsa.privateKey, 'RS256');
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }).ctx), /typ/);
  assert.equal((await verifyJws(context(token, { keys: [rsaJwk] }, { expected_typ: 'JWT' }).ctx)).status, 200);
});

test('typ comparison is case-insensitive (RFC 7515 section 4.1.9)', async () => {
  // RFC 9068 section 2.1 spells at+jwt in lowercase; a server emitting the
  // same media type with different casing must still satisfy a stable scenario.
  const token = makeJws({ ...goodHeader, typ: 'at+JWT' }, claims, rsa.privateKey, 'RS256');
  assert.equal((await verifyJws(context(token, { keys: [rsaJwk] }, { expected_typ: 'at+jwt' }).ctx)).status, 200);
  const upper = makeJws({ ...goodHeader, typ: 'AT+JWT' }, claims, rsa.privateKey, 'RS256');
  assert.equal((await verifyJws(context(upper, { keys: [rsaJwk] }, { expected_typ: 'at+jwt' }).ctx)).status, 200);
});

test('typ comparison tolerates the optional application/ prefix (RFC 7515 section 4.1.9)', async () => {
  const token = makeJws({ ...goodHeader, typ: 'application/at+jwt' }, claims, rsa.privateKey, 'RS256');
  assert.equal((await verifyJws(context(token, { keys: [rsaJwk] }, { expected_typ: 'at+jwt' }).ctx)).status, 200);
  // The prefix is optional on the expected value too.
  const mixed = makeJws({ ...goodHeader, typ: 'at+jwt' }, claims, rsa.privateKey, 'RS256');
  assert.equal((await verifyJws(context(mixed, { keys: [rsaJwk] }, { expected_typ: 'Application/AT+JWT' }).ctx)).status, 200);
});

test('malformed token, failed JWKS fetch, bad JWKS, absolute jwks_uri and missing token all fail', async () => {
  const token = makeJws(goodHeader, claims, rsa.privateKey, 'RS256');
  await assert.rejects(verifyJws(context('a.b', { keys: [rsaJwk] }).ctx), /not a compact JWS/);
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }, {}, 500).ctx), /JWKS fetch failed/);
  await assert.rejects(verifyJws(context(token, { nokeys: 1 }).ctx), /keys array/);
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }, { jwks_uri: 'https://evil.example/jwks' }).ctx), /relative path/);
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }, { token: '{{unbound}}' }).ctx), /with\.token/);
});

test('valid ML-DSA-65 signature passes', async () => {
  const pq = generateKeyPairSync('ml-dsa-65');
  const jwk = { ...pq.publicKey.export({ format: 'jwk' }), kid: 'pq-1', use: 'sig' };
  const token = makeJws({ alg: 'ML-DSA-65', typ: 'token-introspection+jwt', kid: 'pq-1' }, claims, pq.privateKey, 'ML-DSA-65');
  const result = await verifyJws(context(token, { keys: [jwk] }).ctx);
  assert.equal(result.status, 200);
  assert.equal((result.body as Record<string, unknown>).alg, 'ML-DSA-65');
});

test('a truncated ML-DSA signature fails the Table 1 length check', async () => {
  const pq = generateKeyPairSync('ml-dsa-65');
  const jwk = { ...pq.publicKey.export({ format: 'jwk' }), kid: 'pq-1', use: 'sig' };
  const full = makeJws({ alg: 'ML-DSA-65', typ: 'token-introspection+jwt', kid: 'pq-1' }, claims, pq.privateKey, 'ML-DSA-65');
  const [h, p, s] = full.split('.');
  const raw = Buffer.from(s!, 'base64url');
  const truncated = `${h}.${p}.${raw.subarray(0, Math.max(1, raw.length - 16)).toString('base64url')}`;
  await assert.rejects(verifyJws(context(truncated, { keys: [jwk] }).ctx), /bad ML-DSA signature length/);
});

test('a non-canonical base64url tail on an ML-DSA signature or pub is rejected, not silently truncated', async () => {
  const pq = generateKeyPairSync('ml-dsa-65');
  const jwk = { ...pq.publicKey.export({ format: 'jwk' }), kid: 'pq-1', use: 'sig' } as Record<string, unknown>;
  const full = makeJws({ alg: 'ML-DSA-65', typ: 'token-introspection+jwt', kid: 'pq-1' }, claims, pq.privateKey, 'ML-DSA-65');
  const [h, p, s] = full.split('.');
  // A trailing `!` is not base64url: a permissive decoder drops it and would
  // still yield a Table 1-length signature, so strict decoding must reject it
  // before verify (RFC 7515 section 5.2 step 7).
  await assert.rejects(verifyJws(context(`${h}.${p}.${s}!`, { keys: [jwk] }).ctx), /not canonical compact serialization/);
  // Same for the published AKP `pub`: a trailing `!` must make the key
  // incompatible rather than pass with the still-valid decoded length.
  const badPub = { ...jwk, pub: `${String(jwk.pub)}!` };
  await assert.rejects(verifyJws(context(full, { keys: [badPub] }).ctx), /not compatible/);
});

test('an RSA/EC key used for an ML-DSA alg, and an AKP key without pub, are rejected', async () => {
  const pq = generateKeyPairSync('ml-dsa-65');
  const token = makeJws({ alg: 'ML-DSA-65', typ: 'token-introspection+jwt', kid: 'rsa-1' }, claims, pq.privateKey, 'ML-DSA-65');
  // The token names kid 'rsa-1' (an RSA key) → not compatible with AKP.
  await assert.rejects(verifyJws(context(token, { keys: [rsaJwk] }).ctx), /not compatible/);
  // A JWK with kty AKP but missing pub is rejected at the compatibility step.
  const noPub = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'pq-1', use: 'sig' };
  await assert.rejects(verifyJws(context(makeJws({ alg: 'ML-DSA-65', typ: 'token-introspection+jwt', kid: 'pq-1' }, claims, pq.privateKey, 'ML-DSA-65'), { keys: [noPub] }).ctx), /not compatible/);
});

test('an AKP key carrying priv is rejected', async () => {
  const pq = generateKeyPairSync('ml-dsa-65');
  const priv = pq.privateKey.export({ format: 'jwk' }) as Record<string, unknown>;
  const jwk = { kty: 'AKP', alg: 'ML-DSA-65', pub: priv.pub, priv: priv.priv, kid: 'pq-1', use: 'sig' } as Record<string, unknown>;
  const token = makeJws({ alg: 'ML-DSA-65', typ: 'token-introspection+jwt', kid: 'pq-1' }, claims, pq.privateKey, 'ML-DSA-65');
  await assert.rejects(verifyJws(context(token, { keys: [jwk] }).ctx), /not compatible/);
});

test('an AKP key without use:sig is rejected, consistently with check-alg-jwks', async () => {
  const pq = generateKeyPairSync('ml-dsa-65');
  const pub = pq.publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  // Omitting `use` (or a non-sig `use`) makes the AKP key incompatible for
  // verify-jws, exactly as keyCompatibleWithAlg does for check-alg-jwks — the
  // two JWKS consumers must agree (RFC 9964 §3: an AKP key is a signing key).
  const noUse = { ...pub, kid: 'pq-1' };
  const token = makeJws({ alg: 'ML-DSA-65', typ: 'token-introspection+jwt', kid: 'pq-1' }, claims, pq.privateKey, 'ML-DSA-65');
  await assert.rejects(verifyJws(context(token, { keys: [noUse] }).ctx), /not compatible/);
  const wrongUse = { ...pub, kid: 'pq-1', use: 'enc' };
  await assert.rejects(verifyJws(context(token, { keys: [wrongUse] }).ctx), /not compatible/);
});

test('a padded/whitespace compact serialization is rejected, including ML-DSA whitespace tails and padded segments', async () => {
  const pq = generateKeyPairSync('ml-dsa-65');
  const jwk = { ...pq.publicKey.export({ format: 'jwk' }), kid: 'pq-1', use: 'sig' };
  const token = makeJws({ alg: 'ML-DSA-65', typ: 'JWT', kid: 'pq-1' }, claims, pq.privateKey, 'ML-DSA-65');
  const [h, p, s] = token.split('.');
  const options = { expected_typ: 'JWT', algs: ['ML-DSA-65'] };
  // The exact 4412-character signature must be checked on the ORIGINAL token:
  // appending a whitespace character to any segment or to the token must not
  // be trimmed into a passing verification.
  for (const padded of [`${token} `, `${token}\t`, `${token}\n`, ` ${token}`, `${h} .${p}.${s}`, `${h}.${p} .${s}`, `${h}.${p}.${s} `]) {
    await assert.rejects(
      verifyJws(context(padded, { keys: [jwk] }, options).ctx),
      /not canonical compact serialization/,
      `padded token must fail: ${JSON.stringify(padded.slice(-8))}`,
    );
  }
  // Base64 `=` padding in any segment is noncanonical compact serialization.
  await assert.rejects(verifyJws(context(`${h}=.${p}.${s}`, { keys: [jwk] }, options).ctx), /not canonical compact serialization/);
  await assert.rejects(verifyJws(context(`${h}.${p}=.${s}`, { keys: [jwk] }, options).ctx), /not canonical compact serialization/);
  await assert.rejects(verifyJws(context(`${h}.${p}.${s}=`, { keys: [jwk] }, options).ctx), /not canonical compact serialization/);
  // A canonical token still passes: the check is on serialization, not a
  // whole-token length ceiling.
  assert.equal((await verifyJws(context(token, { keys: [jwk] }, options).ctx)).status, 200);
});

test('an ML-DSA-65 compact signature segment is exactly 4412 canonical characters', async () => {
  const pq = generateKeyPairSync('ml-dsa-65');
  const jwk = { ...pq.publicKey.export({ format: 'jwk' }), kid: 'pq-1', use: 'sig' };
  const token = makeJws({ alg: 'ML-DSA-65', typ: 'JWT', kid: 'pq-1' }, claims, pq.privateKey, 'ML-DSA-65');
  const [h, p, s] = token.split('.');
  assert.equal(s!.length, 4412, 'RFC 9964 Table 1: 3309 bytes in canonical base64url');
  // A one-character-short segment cannot be canonical base64url of 3309 bytes
  // and must fail before verification, never be padded into a pass.
  const short = `${h}.${p}.${s!.slice(0, -1)}`;
  await assert.rejects(
    verifyJws(context(short, { keys: [jwk] }, { expected_typ: 'JWT', algs: ['ML-DSA-65'] }).ctx),
    /bad ML-DSA signature length|not canonical base64url/,
  );
});

test('a JWT response body captured as text.body decodes through jwt.<var> capture', () => {
  const token = makeJws(goodHeader, claims, rsa.privateKey, 'RS256');
  const actual = toActualResponse(200, { 'content-type': 'application/token-introspection+jwt' }, token);
  const body = captureValue('text.body', actual);
  assert.equal(body, token);
  const scope = new Map([['jws', body!]]);
  assert.equal(captureValue('jwt.jws.header.typ', actual, scope), 'token-introspection+jwt');
  assert.equal(captureValue('jwt.jws.payload.token_introspection.active', actual, scope), 'true');
});
