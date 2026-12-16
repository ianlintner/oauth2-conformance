/**
 * ML-DSA (RFC 9964) runner signing-key tests: `loadMlDsaSigningKey` mints a
 * post-quantum key with Node's built-in `crypto` (Node >= 24), and the public
 * JWK it exports is a strict `{kty, alg, pub}` subset with no private material.
 *
 * This replaces the epic's one-off `node -e` probe as a checked-in unit test.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify as cryptoVerify, createPublicKey } from 'node:crypto';
import { b64url, loadMlDsaSigningKey, signMlDsa } from '../src/signing-key.js';

const LEVELS = [
  { alg: 'ML-DSA-44', pubBytes: 1312, sigBytes: 2420 },
  { alg: 'ML-DSA-65', pubBytes: 1952, sigBytes: 3309 },
  { alg: 'ML-DSA-87', pubBytes: 2592, sigBytes: 4627 },
] as const;

test('loadMlDsaSigningKey exports a strict {kty, alg, pub} public JWK with no priv/d', () => {
  const store = new Map<string, string>();
  const { publicJwk } = loadMlDsaSigningKey(store, 'k1');
  assert.deepEqual(Object.keys(publicJwk), ['kty', 'alg', 'pub'], 'key order must be exactly kty, alg, pub');
  assert.equal(publicJwk.kty, 'AKP');
  assert.equal(publicJwk.alg, 'ML-DSA-65');
  assert.equal(typeof publicJwk.pub, 'string');
  assert.equal(publicJwk.priv, undefined, 'the FIPS 204 priv seed must never be exported');
  assert.equal((publicJwk as Record<string, unknown>).d, undefined);
});

test('each ML-DSA level signs, and the signature is exactly the RFC 9964 Table 1 length', () => {
  const store = new Map<string, string>();
  for (const { alg, pubBytes, sigBytes } of LEVELS) {
    const { privateKey, publicJwk } = loadMlDsaSigningKey(store, `k-${alg}`, alg);
    assert.equal(publicJwk.alg, alg);
    assert.equal(Buffer.from(publicJwk.pub ?? '', 'base64url').length, pubBytes, `${alg} pub is ${pubBytes} bytes`);
    const signature = signMlDsa(privateKey, 'signing-input');
    assert.equal(Buffer.from(signature, 'base64url').length, sigBytes, `${alg} signature is ${sigBytes} bytes`);
  }
});

test('a minted ml-dsa-65 signature verifies against the exported public JWK', () => {
  const store = new Map<string, string>();
  const { privateKey, publicJwk } = loadMlDsaSigningKey(store, 'verify');
  const signingInput = `x-${Math.random().toString(36)}64`;
  const signature = signMlDsa(privateKey, signingInput);
  const key = createPublicKey({ key: publicJwk as never, format: 'jwk' });
  assert.equal(cryptoVerify(null, Buffer.from(signingInput), key, Buffer.from(signature, 'base64url')), true);
  // A tampered input must not verify (the sig length alone is not the check).
  assert.equal(cryptoVerify(null, Buffer.from(`${signingInput}Z`), key, Buffer.from(signature, 'base64url')), false);
});

test('loadMlDsaSigningKey reuses a named key across calls, distinct across alg levels', () => {
  const store = new Map<string, string>();
  const a = loadMlDsaSigningKey(store, 'same', 'ML-DSA-65');
  const b = loadMlDsaSigningKey(store, 'same', 'ML-DSA-65');
  assert.equal(b.publicJwk.pub, a.publicJwk.pub, 'same kid + alg reuses the key');
  const c = loadMlDsaSigningKey(store, 'same', 'ML-DSA-44');
  assert.notEqual(c.publicJwk.pub, a.publicJwk.pub, 'a different alg level is a different key slot');
});

// Node's built-in crypto provides ML-DSA-44/65/87 keygen and signing from
// Node 24.6.0, which is also this package's declared engine floor
// (`package.json` `engines.node: ">=24.6.0"`). This test guards that the keys
// the runner actually mints are usable on the CI Node (Ubuntu binaries) and
// fails loudly on a Node that lacks ML-DSA — it does not (and cannot, as a unit
// test) independently prove the upstream engine-floor claim, which Node's own
// release notes document. CI exercises it on the pinned Node major.
test('Node built-in crypto supports ml-dsa-44/65/87 keygen and sign', () => {
  for (const alg of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'] as const) {
    const { privateKey } = generateKeyPairSync(alg);
    assert.equal(sign(null, Buffer.from('input'), privateKey).length > 0, true);
    assert.equal(b64url('x').length > 0, true);
  }
});
