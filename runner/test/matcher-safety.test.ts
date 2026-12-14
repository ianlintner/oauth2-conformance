/**
 * Regression guards for the semgrep hardening: `$regex` compilation is
 * centralised for trusted scenario patterns, and dotted capture paths never
 * traverse Object.prototype members.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compileScenarioRegex, ownField } from '../src/matchers.js';
import { fieldAt } from '../src/jwt.js';
import { captureValue, compareResponse, type ActualResponse } from '../src/compare.js';
import { parseExpectation } from '../src/scenario.js';

test('compileScenarioRegex compiles trusted scenario patterns and throws on invalid ones', () => {
  assert.equal(compileScenarioRegex('^oauth2_[a-z]+$').test('oauth2_read'), true);
  assert.equal(compileScenarioRegex('^oauth2_[a-z]+$').test('other'), false);
  assert.throws(() => compileScenarioRegex('['));
});

test('ownField reads own JSON members only and refuses prototype-chained keys', () => {
  const value = JSON.parse('{"iss":"https://op.example","nested":{"typ":"JWT"}}') as object;
  assert.equal(ownField(value, 'iss'), 'https://op.example');
  assert.equal(ownField(ownField(value, 'nested') as object, 'typ'), 'JWT');
  assert.equal(ownField(value, '__proto__'), undefined);
  assert.equal(ownField(value, 'constructor'), undefined);
  assert.equal(ownField(value, 'prototype'), undefined);
  assert.equal(ownField(value, 'toString'), undefined, 'inherited members are not capture fields');
  assert.equal(fieldAt(value, 'nested.typ'), 'JWT');
  assert.equal(fieldAt(value, '__proto__.polluted'), undefined);
  assert.equal(({} as Record<string, unknown>).polluted, undefined, 'prototype was not polluted');
});

test('redirect query/fragment keys from the SUT cannot pollute prototypes or satisfy inherited-name expectations', () => {
  const location = 'https://client.example/cb?__proto__=polluted&code=ok';
  const actual: ActualResponse = { status: 302, headers: { location }, body: undefined };
  const expect = parseExpectation({
    status: 302,
    redirect: { location, query: { toString: 'inherited' }, fragment: { toString: 'x' } },
  }, 'expect');
  const diffs = compareResponse(expect, actual);
  assert.ok(diffs.some((d) => d.path === 'redirect.query.toString' && /missing/.test(d.reason)), 'inherited toString is not a query member');
  assert.ok(diffs.some((d) => d.path === 'redirect.fragment.toString' && /missing/.test(d.reason)), 'fragment key lives in the fragment, not query');
  assert.equal(({} as Record<string, unknown>).polluted, undefined, 'Location __proto__ key did not pollute Object.prototype');
  assert.equal(({} as Record<string, unknown>).toString === Object.prototype.toString, true);
  assert.equal(captureValue('redirect.query.toString', actual), undefined);
  assert.equal(captureValue('redirect.query.code', actual), 'ok', 'ordinary captured query values still work');
});
