/**
 * JWKS RSA modulus-size matcher: the runner cannot rely on a SUT-side helper,
 * so it decodes the public modulus from the advertised JWK itself.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';

import { compareResponse, type ActualResponse } from '../src/compare.js';

function rsaJwk(bits: number) {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: bits });
  const jwk = publicKey.export({ format: 'jwk' }) as { n: string; e: string };
  return { kty: 'RSA', n: jwk.n, e: jwk.e, use: 'sig', alg: 'RS256', kid: `k-${bits}` };
}

function jwksResponse(keys: unknown[]): ActualResponse {
  return { status: 200, headers: { 'content-type': 'application/json' }, body: { keys } };
}

test('$rsaModulusBitsAtLeast passes when every RSA key meets the floor', () => {
  const jwk = rsaJwk(2048);
  const expect = { status: 200, json: { $rsaModulusBitsAtLeast: { bits: 2048 } } } as never;
  assert.deepEqual(compareResponse(expect, jwksResponse([jwk])), []);
});

test('$rsaModulusBitsAtLeast fails when an RSA key is below the floor', () => {
  const jwk = rsaJwk(1024);
  const expect = { status: 200, json: { $rsaModulusBitsAtLeast: { bits: 2048 } } } as never;
  assert.equal(compareResponse(expect, jwksResponse([jwk])).length, 1);
});

test('$rsaModulusBitsAtLeast ignores EC and OKP keys', () => {
  const expect = { status: 200, json: { $rsaModulusBitsAtLeast: { bits: 3072 } } } as never;
  const keys = [
    { kty: 'EC', crv: 'P-256', x: 'AAAA', y: 'BBBB', kid: 'ec' },
    { kty: 'OKP', crv: 'Ed25519', x: 'AAAA', kid: 'okp' },
  ];
  assert.deepEqual(compareResponse(expect, jwksResponse(keys)), []);
});

test('$rsaModulusBitsAtLeast with any:true passes when one RSA key meets the threshold', () => {
  const expect = { status: 200, json: { $rsaModulusBitsAtLeast: { bits: 3072, any: true } } } as never;
  assert.deepEqual(compareResponse(expect, jwksResponse([rsaJwk(2048), rsaJwk(3072)])), []);
  assert.equal(compareResponse(expect, jwksResponse([rsaJwk(2048)])).length, 1);
});

test('$hasKeyType passes when a JWK of the requested kty is advertised', () => {
  const expect = { status: 200, json: { $hasKeyType: 'EC' } } as never;
  const keys = [
    { kty: 'RSA', n: 'AAAA', e: 'AQAB' },
    { kty: 'EC', crv: 'P-256', x: 'AAAA', y: 'BBBB' },
  ];
  assert.deepEqual(compareResponse(expect, jwksResponse(keys)), []);
});

test('$hasKeyType fails when no JWK of the requested kty is advertised', () => {
  const expect = { status: 200, json: { $hasKeyType: 'OKP' } } as never;
  const keys = [{ kty: 'RSA', n: 'AAAA', e: 'AQAB' }];
  const diffs = compareResponse(expect, jwksResponse(keys));
  assert.equal(diffs.length, 1);
  assert.match(diffs[0]!.reason, /no JWK with kty/);
});

test('$hasKeyType accepts a list of alternative kty values', () => {
  const expect = { status: 200, json: { $hasKeyType: ['EC', 'OKP'] } } as never;
  const keys = [{ kty: 'OKP', crv: 'Ed25519', x: 'AAAA' }];
  assert.deepEqual(compareResponse(expect, jwksResponse(keys)), []);
});

test('rsaModulusBits reports the exact size of a non-byte-aligned modulus', async () => {
  const { rsaModulusBits } = await import('../src/matchers.js');
  // 0x01 followed by 256 bytes => 2049 bits; a leading byte below 0x80 is valid.
  const n = Buffer.concat([Buffer.from([0x01]), Buffer.alloc(256, 0xff)]).toString('base64url');
  assert.equal(rsaModulusBits(n), 2049);
  // A 512-bit modulus is reported as a size, not as a malformed value.
  const small = Buffer.concat([Buffer.from([0x80]), Buffer.alloc(63, 0xff)]).toString('base64url');
  assert.equal(rsaModulusBits(small), 512);
});

test('$rsaModulusBitsAtLeast reports a short modulus as below required size', () => {
  const expect = { status: 200, json: { $rsaModulusBitsAtLeast: { bits: 2048 } } } as never;
  const jwk = { kty: 'RSA', n: Buffer.concat([Buffer.from([0x80]), Buffer.alloc(63, 0xff)]).toString('base64url'), e: 'AQAB' };
  const diffs = compareResponse(expect, jwksResponse([jwk]));
  assert.equal(diffs.length, 1);
  assert.match(diffs[0]!.reason, /below required size/);
});

test('$rsaModulusBitsAtLeast rejects a non-positive bits option', () => {
  const expect = { status: 200, json: { $rsaModulusBitsAtLeast: { bits: 0 } } } as never;
  const diffs = compareResponse(expect, jwksResponse([rsaJwk(2048)]));
  assert.equal(diffs.length, 1);
});

test('$rsaModulusBitsAtLeast fails closed on a malformed RSA modulus', () => {
  const expect = { status: 200, json: { $rsaModulusBitsAtLeast: { bits: 2048 } } } as never;
  const jwk = { kty: 'RSA', n: '!!!not-base64url!!!', e: 'AQAB' };
  const diffs = compareResponse(expect, jwksResponse([jwk]));
  assert.equal(diffs.length, 1);
  assert.match(diffs[0]!.reason, /invalid RSA modulus/);
});

test('$hasKeyType failure reports key types/counts and never raw JWK bytes', () => {
  const expect = { status: 200, json: { $hasKeyType: 'AKP' } } as never;
  const keys = [
    { kty: 'RSA', n: 'PRIVATE-SENTINEL', e: 'AQAB' },
    { kty: 'EC', crv: 'P-256', x: 'AAAASEED', y: 'BBBBSEED', d: 'PRIVATE-SENTINEL' },
  ];
  const diffs = compareResponse(expect, jwksResponse(keys));
  assert.equal(diffs.length, 1);
  assert.match(diffs[0]!.reason, /no JWK with kty AKP/);
  // The summary must name the key types and counts, not echo key material.
  assert.equal(diffs[0]!.actual, 'EC x1, RSA x1');
  const serialized = JSON.stringify(diffs[0]);
  assert.ok(!serialized.includes('PRIVATE-SENTINEL'));
  assert.ok(!serialized.includes('AAAASEED'));
  assert.ok(!serialized.includes('BBBBSEED'));
});

test('$hasKeyType summarizes a malformed non-string kty with a placeholder instead of throwing', () => {
  const expect = { status: 200, json: { $hasKeyType: 'AKP' } } as never;
  const keys = [
    { kty: 'RSA', n: 'AAAA', e: 'AQAB' },
    { kty: { toString: null } },
  ];
  const diffs = compareResponse(expect, jwksResponse(keys));
  assert.equal(diffs.length, 1);
  assert.match(diffs[0]!.reason, /no JWK with kty AKP/);
  // The failing summary must name a placeholder, not throw on String({toString:null}).
  assert.match(diffs[0]!.actual as string, /non-string kty/);
  assert.doesNotThrow(() => JSON.stringify(diffs[0]));
});
