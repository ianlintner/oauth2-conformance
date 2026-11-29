/**
 * `$schemeOfCapture` matcher: a URL in `expect.json` must carry the same URI
 * scheme as a URL captured earlier in the run (used to compare a metadata
 * URL's scheme with the issuer's without hard-coding http/https).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareResponse, type ActualResponse } from '../src/compare.js';
import { uriScheme } from '../src/matchers.js';

function response(body: unknown): ActualResponse {
  return { status: 200, headers: { 'content-type': 'application/json' }, text: JSON.stringify(body), body } as ActualResponse;
}
const expectation = { status: 200, json: { jwks_uri: { $schemeOfCapture: 'issuer' } } } as never;

test('uriScheme lowercases and rejects non-absolute values', () => {
  assert.equal(uriScheme('HTTPS://a.example/x'), 'https');
  assert.equal(uriScheme('com.example.app:/cb'), 'com.example.app');
  assert.equal(uriScheme('/relative'), undefined);
  assert.equal(uriScheme(42), undefined);
});

test('$schemeOfCapture passes when schemes match, regardless of host and case', () => {
  const scope = new Map([['issuer', 'http://localhost:8080']]);
  assert.deepEqual(compareResponse(expectation, response({ jwks_uri: 'HTTP://other.example/jwks' }), scope), []);
});

test('$schemeOfCapture fails on a scheme mismatch', () => {
  const scope = new Map([['issuer', 'https://as.example']]);
  const diffs = compareResponse(expectation, response({ jwks_uri: 'http://as.example/jwks' }), scope);
  assert.equal(diffs.length, 1);
  assert.match(diffs[0]?.reason ?? '', /scheme differs/);
});

test('$schemeOfCapture fails on a missing member or missing capture', () => {
  const scope = new Map([['issuer', 'https://as.example']]);
  assert.equal(compareResponse(expectation, response({}), scope).length, 1);
  assert.equal(compareResponse(expectation, response({ jwks_uri: 'https://as.example/jwks' }), new Map()).length, 1);
});
