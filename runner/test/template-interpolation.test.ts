/**
 * Regression coverage for the `{{name}}` scope interpolation used by the
 * runner helpers. The three inline `/\{\{([^}]+)\}\}/g` calls were flagged
 * `js/polynomial-redos`: a string of many `{{` with no `}}` makes the engine
 * backtrack quadratically. These tests pin the interpolation semantics and
 * require a linear-time implementation.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveTemplate } from '../src/helpers.js';

test('resolveTemplate substitutes named scope variables', () => {
  const scope = new Map([['lvl', 'urn:silver'], ['code', 'abc']]);
  assert.equal(resolveTemplate('acr={{lvl}}&code={{code}}', scope), 'acr=urn:silver&code=abc');
});

test('resolveTemplate replaces an unbound variable with an empty string', () => {
  assert.equal(resolveTemplate('x{{missing}}y', new Map()), 'xy');
});

test('resolveTemplate passes a string with no placeholders through unchanged', () => {
  assert.equal(resolveTemplate('urn:basic', new Map()), 'urn:basic');
});

test('resolveTemplate leaves a malformed placeholder untouched', () => {
  // A lone `}` before the pair cannot close `[^}]+` in the original regex.
  const scope = new Map([['a}b', 'X']]);
  assert.equal(resolveTemplate('{{a}b}}', scope), '{{a}b}}');
  assert.equal(resolveTemplate('{{}}', new Map()), '{{}}');
});

test('resolveTemplate handles the polynomial-ReDoS witness in linear time', { timeout: 5000 }, () => {
  // `{{` repeated with no `}}` is the exact CodeQL witness ("strings starting
  // with '{{{{' and with many repetitions of '{{{{|'"). The old regex takes
  // O(n^2) here; a linear scan returns immediately.
  const evil = '{{x|'.repeat(20_000);
  const started = Date.now();
  const out = resolveTemplate(evil, new Map());
  assert.equal(out, evil, 'no complete placeholder means nothing is substituted');
  assert.ok(Date.now() - started < 2000, 'interpolation must not backtrack on brace-heavy input');
});
