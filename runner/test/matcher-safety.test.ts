/**
 * Regression guards for the semgrep hardening: `$regex` compilation is
 * centralised for trusted scenario patterns, and dotted capture paths never
 * traverse Object.prototype members.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compileScenarioRegex, ownField } from '../src/matchers.js';
import { fieldAt } from '../src/jwt.js';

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
