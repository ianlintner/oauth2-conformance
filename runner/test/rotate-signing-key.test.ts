/**
 * C-09 ticket 4: `rotate-signing-key` (contract sut-interface.md section 7.14).
 * Tests exercise the real helper against an injected `send`, plus the SUT
 * config parser and the capability schema. RED first: no helper exists yet.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { rotateSigningKey } from '../src/sut-helpers.js';
import { parseSutConfig, type SutRuntime } from '../src/sut-runtime.js';
import type { HelperContext } from '../src/runner.js';
import type { ActualResponse } from '../src/compare.js';

const runnerDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(runnerDir, '..');

function ctx(withArgs: Record<string, unknown>, extra: Partial<HelperContext> & { sut?: SutRuntime } = {}): HelperContext {
  return { with: withArgs, scope: new Map(), send: async () => ({ status: 200, headers: {} }), ...extra } as HelperContext;
}

const ROTATED: ActualResponse = {
  status: 200,
  headers: {},
  body: { new_kid: 'kid-new', previous_kid: 'kid-old' },
};

// ---- RED: helper exists, is gated by --sut-config, posts the exact body ----

test('rotate-signing-key fails closed when no rotation endpoint is configured', async () => {
  await assert.rejects(
    rotateSigningKey(ctx({ alg: 'RS256', grace_seconds: 60 })),
    /rotate-signing-key: no endpoint configured \(set sutConfig\.rotateSigningKey\.path\)/,
  );
});

test('rotate-signing-key POSTs {alg, grace_seconds} to the configured path and returns new_kid/previous_kid', async () => {
  const sut: SutRuntime = { rotateSigningKey: { path: '/conformance/rotate-signing-key' } };
  const sent: Array<{ method: string; url: string; headers: Record<string, string>; body?: string }> = [];
  const result = await rotateSigningKey(ctx({ alg: 'RS256', grace_seconds: 90 }, {
    sut,
    send: async (req) => (sent.push(req), ROTATED),
  }));
  assert.equal(result, ROTATED);
  assert.deepEqual(sent.map((r) => [r.method, r.url, r.headers['content-type'], r.body]), [
    ['POST', '/conformance/rotate-signing-key', 'application/json', '{"alg":"RS256","grace_seconds":90}'],
  ]);
});

test('rotate-signing-key interpolates alg/grace_seconds and honors a path override', async () => {
  const sut: SutRuntime = { rotateSigningKey: { path: '/conformance/rotate-signing-key' } };
  const sent: string[] = [];
  await rotateSigningKey(ctx({ alg: '{{a}}', grace_seconds: '{{g}}', path: '/conformance/custom-rotate' }, {
    sut,
    scope: new Map([['a', 'ES256'], ['g', '0']]),
    send: async (req) => (sent.push(`${req.url} ${req.body ?? ''}`), ROTATED),
  }));
  assert.deepEqual(sent, ['/conformance/custom-rotate {"alg":"ES256","grace_seconds":0}']);
});

test('rotate-signing-key rejects malformed input before any request', async () => {
  const sut: SutRuntime = { rotateSigningKey: { path: '/conformance/rotate-signing-key' } };
  const send = async (): Promise<ActualResponse> => assert.fail('must not send');
  for (const withArgs of [
    {},
    { alg: '', grace_seconds: 1 },
    { alg: 'RS256' },
    { alg: 'RS256', grace_seconds: -1 },
    { alg: 'RS256', grace_seconds: 1.5 },
    { alg: 'RS256', grace_seconds: '1e3' },
    { alg: 'RS256', grace_seconds: 'abc' },
    { alg: 'RS256', grace_seconds: 99_999_999_999 },
  ]) {
    await assert.rejects(rotateSigningKey(ctx(withArgs, { sut, send })), /rotate-signing-key: with\./, JSON.stringify(withArgs));
  }
});

test('rotate-signing-key fails closed on a non-2xx answer', async () => {
  const sut: SutRuntime = { rotateSigningKey: { path: '/conformance/rotate-signing-key' } };
  await assert.rejects(
    rotateSigningKey(ctx({ alg: 'RS256', grace_seconds: 1 }, { sut, send: async () => ({ status: 404, headers: {}, body: undefined }) })),
    /rotate-signing-key: SUT answered 404/,
  );
});

test('rotate-signing-key rejects a 2xx response with a malformed rotation body', async () => {
  const sut: SutRuntime = { rotateSigningKey: { path: '/conformance/rotate-signing-key' } };
  for (const body of [undefined, 'not json', {}, { new_kid: 'x' }, { previous_kid: 'y' }, { new_kid: 1, previous_kid: 'y' }, { new_kid: 'x', previous_kid: 'y', private_key: 'secret' }]) {
    const response: ActualResponse = { status: 200, headers: {}, body };
    await assert.rejects(
      rotateSigningKey(ctx({ alg: 'RS256', grace_seconds: 1 }, { sut, send: async () => response })),
      /rotate-signing-key: response/,
      JSON.stringify(body),
    );
  }
});

// ---- SUT config validation ------------------------------------------------

test('parseSutConfig accepts and validates rotateSigningKey strictly', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'rotcfg-'));
  assert.deepEqual((await parseSutConfig('rotateSigningKey: { path: /conformance/rotate-signing-key }', dir)).rotateSigningKey, {
    path: '/conformance/rotate-signing-key',
  });
  await assert.rejects(parseSutConfig('rotateSigningKey: {}', dir), /rotateSigningKey\.path must be a nonempty string/);
  await assert.rejects(parseSutConfig('rotateSigningKey: { path: "//evil" }', dir), /must start with a single \//);
  await assert.rejects(parseSutConfig('rotateSigningKey: { path: /p, x: 1 }', dir), /unknown key "x"/);
});

// ---- capability advertisement --------------------------------------------

test('capabilities schema accepts key-rotation as an independent optional capability', async () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
  const valid = ajv.compile(JSON.parse(await readFile(path.join(repoRoot, 'schemas', 'sut-capabilities.schema.json'), 'utf8')) as object);
  assert.equal(valid({ interface_version: 2, capabilities: ['key-rotation'] }), true);
  assert.equal(valid({ interface_version: 2, capabilities: [] }), true, 'a SUT without key-rotation stays valid');
  assert.equal(valid({ interface_version: 2, capabilities: ['key-rotations'] }), false);
});
