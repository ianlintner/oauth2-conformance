/**
 * Regression guard for the review finding on PR #71: a `$regex` pattern's
 * `{{var}}` substitution must be escaped so SUT-captured text can never
 * supply regex syntax (ReDoS) — it only ever matches literally. Both parser
 * paths are covered: `$regex` inside `expect.json` and `$regex` as a header
 * matcher. Authored literal pattern text and trusted config substitutions
 * (plain identifiers) keep their regex meaning.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { compareResponse } from '../src/compare.js';
import { escapeRegExp } from '../src/matchers.js';

test('escapeRegExp escapes every metacharacter', () => {
  assert.equal(escapeRegExp('a.b*c+?^${}()|[]\\'), 'a\\.b\\*c\\+\\?\\^\\$\\{\\}\\(\\)\\|\\[\\]\\\\');
});

test('a captured value with regex metacharacters matches literally, not as regex syntax', () => {
  // The capture holds SUT response text that happens to look like a regex.
  const scope = new Map<string, string>([['captured', 'a.c']]);
  const expect = { status: 200, json: { value: { $regex: '^{{captured}}$' } } } as never;
  // Literal 'a.c' matches only the exact string 'a.c', not 'abc' or 'aXc'.
  assert.deepEqual(compareResponse(expect, { status: 200, headers: {}, body: { value: 'a.c' } }, scope), []);
  assert.equal(compareResponse(expect, { status: 200, headers: {}, body: { value: 'abc' } }, scope).length, 1);
  assert.equal(compareResponse(expect, { status: 200, headers: {}, body: { value: 'aXc' } }, scope).length, 1);
});

test('a captured value cannot inject a gap (ReDoS) quantifier into a JSON $regex', () => {
  // Without escaping, 'a(a+)+$' would be a classic ReDoS pattern. Escaped, it
  // only matches the literal string.
  const scope = new Map<string, string>([['captured', '(a+)+$']]);
  const expect = { status: 200, json: { value: { $regex: '^{{captured}}' } } } as never;
  assert.deepEqual(compareResponse(expect, { status: 200, headers: {}, body: { value: '(a+)+$' } }, scope), []);
  assert.equal(compareResponse(expect, { status: 200, headers: {}, body: { value: 'aaaa' } }, scope).length, 1);
});

test('a captured value cannot inject regex syntax into a header $regex', () => {
  const scope = new Map<string, string>([['captured', 'a.c*']]);
  const expect = { status: 200, headers: { 'x-test': { $regex: '^{{captured}}$' } } } as never;
  assert.deepEqual(compareResponse(expect, { status: 200, headers: { 'x-test': 'a.c*' }, body: undefined }, scope), []);
  assert.equal(compareResponse(expect, { status: 200, headers: { 'x-test': 'abc' }, body: undefined }, scope).length, 1);
});

test('authored literal regex syntax still works (trusted scenario patterns are untouched)', () => {
  const expect = { status: 200, json: { value: { $regex: '^[a-z]+\\.[a-z]+$' } } } as never;
  assert.deepEqual(compareResponse(expect, { status: 200, headers: {}, body: { value: 'iss.aud' } }), []);
  assert.equal(compareResponse(expect, { status: 200, headers: {}, body: { value: '123' } }).length, 1);
});

test('trusted config substitutions (metric identifiers) resolve unchanged in a JSON $regex', () => {
  const scope = new Map<string, string>([['metrics.requestsTotal', 'oauth2_server_http_requests_total']]);
  const expect = { status: 200, json: { exposition: { $regex: '# HELP {{metrics.requestsTotal}}' } } } as never;
  assert.deepEqual(
    compareResponse(expect, { status: 200, headers: {}, body: { exposition: '# HELP oauth2_server_http_requests_total 42' } }, scope),
    [],
  );
});

test('a header $regex longer than 512 characters is rejected, not compiled', () => {
  const expect = { status: 200, headers: { 'x-test': { $regex: 'a'.repeat(600) } } } as never;
  const diffs = compareResponse(expect, { status: 200, headers: { 'x-test': 'a' }, body: undefined });
  assert.ok(diffs.some((d) => /exceeds 512 characters/.test(d.reason)));
});
