/**
 * RED tests for strict semantic header checks (review-f1 on PR #56).
 *
 * These tests are written BEFORE the implementation: they pin the behavior
 * that `frame-ancestors *` must not pass a framing-protection assertion and
 * that lowercase `DENY` must pass.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { compareResponse, type ActualResponse } from '../src/compare.js';

function resp(headers: Record<string, string>): ActualResponse {
  return { status: 200, headers, body: undefined };
}

const framingExpect = {
  status: 200,
  headers: {
    $anyHeader: {
      checks: [
        { header: 'x-frame-options', check: 'oneOf', values: ['DENY', 'SAMEORIGIN'] },
        { header: 'content-security-policy', check: 'frameAncestors', values: ['none', 'self'] },
      ],
    },
  },
} as never;
test('frame-ancestors * does not satisfy framing protection', () => {
  const diffs = compareResponse(framingExpect, resp({ 'content-security-policy': "default-src 'self'; frame-ancestors *" }));
  assert.equal(diffs.length, 1);
});

test('frame-ancestors with an allowlisted origin does not satisfy framing protection', () => {
  const diffs = compareResponse(framingExpect, resp({ 'content-security-policy': "frame-ancestors 'none' https://evil.example" }));
  assert.equal(diffs.length, 1);
});

test('lowercase x-frame-options deny is accepted', () => {
  assert.deepEqual(compareResponse(framingExpect, resp({ 'x-frame-options': 'deny' })), []);
});

test('a duplicated X-Frame-Options header is rejected', () => {
  const diffs = compareResponse(framingExpect, resp({ 'x-frame-options': 'DENY, SAMEORIGIN' }));
  assert.equal(diffs.length, 1);
});

test('valid frame-ancestors none in CSP passes', () => {
  const cspExpect = {
    status: 200,
    headers: { 'content-security-policy': { $headerCheck: { check: 'frameAncestors', values: ['none', 'self'] } } },
  } as never;
  assert.deepEqual(compareResponse(cspExpect, resp({ 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" })), []);
});

test('external script source fails third-party CSP check', () => {
  const cspExpect = {
    status: 200,
    headers: { 'content-security-policy': { $headerCheck: { check: 'noThirdPartyFetch' } } },
  } as never;
  const diffs = compareResponse(cspExpect, resp({ 'content-security-policy': "default-src 'self'; script-src 'self' https://cdn.evil.example" }));
  assert.equal(diffs.length, 1);
  assert.deepEqual(compareResponse(cspExpect, resp({ 'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'" })), []);
});
