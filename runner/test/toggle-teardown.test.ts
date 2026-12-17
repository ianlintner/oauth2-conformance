/** Slice 1: stateful SUT toggle teardown isolation through the real scenario engine. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { Scenario } from '../src/scenario.js';
import { runScenarios, type RunOptions } from '../src/runner.js';
import { dpopNonceMode, storageFault } from '../src/sut-helpers.js';
import type { ActualResponse } from '../src/compare.js';

interface ToggleCall { path: string; body: unknown }
type Step = Scenario['steps'][number];
const scenario = (id: string, steps: Step[]): Scenario =>
  ({ id, status: 'stable', profile: 'core', requirements: ['OPS-3.2-ready-503-when-storage-unhealthy'], steps }) as Scenario;
const useStep = (id: string, use: string, withArgs: Record<string, unknown>): Step => ({ id, use, with: withArgs }) as Step;
const requestStep = (id: string): Step => ({ id, request: { method: 'GET', path: '/health' } }) as Step;
const throwingHelper = async (): Promise<ActualResponse> => { throw new Error('step exploded'); };

/** Fake SUT: records every /conformance/* POST; optional reset status/network failure. */
function toggleHarness(calls: ToggleCall[], options: {
  resetStatus?: number; networkFailurePath?: string;
} = {}): RunOptions {
  const fetchImpl = ((input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    if (!url.startsWith('http://sut/')) return Promise.reject(new Error(`unexpected URL ${url}`));
    const path = url.slice('http://sut'.length);
    if (!path.startsWith('/conformance/')) {
      return Promise.resolve(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
    }
    const body = String(init?.body ?? '') === '' ? undefined : JSON.parse(String(init?.body)) as Record<string, unknown>;
    calls.push({ path, body });
    const reset = body?.required === false || body?.enabled === false;
    if (reset && options.networkFailurePath === path) return Promise.reject(new Error('network down'));
    return Promise.resolve(new Response(JSON.stringify(body ?? {}), {
      status: reset ? (options.resetStatus ?? 200) : 200, headers: { 'content-type': 'application/json' },
    }));
  }) as typeof fetch;
  return {
    baseUrl: 'http://sut', implementation: 'fake', contract: '0.1.0',
    helpers: { 'dpop-nonce-mode': dpopNonceMode, 'storage-fault': storageFault }, fetchImpl,
  };
}
const withBoom = (options: RunOptions): RunOptions => ({ ...options, helpers: { ...options.helpers, boom: throwingHelper } });
const callsOf = (calls: ToggleCall[]): Array<[string, unknown]> => calls.map((call) => [call.path, call.body]);

test('(a1) reset HTTP 500: diagnostic and teardown diff reason', async () => {
  const calls: ToggleCall[] = [];
  const report = await runScenarios([
    scenario('s1', [useStep('on', 'dpop-nonce-mode', { required: true }), requestStep('probe')]),
  ], withBoom(toggleHarness(calls, { resetStatus: 500 })));
  const result = report.results[0]!;
  assert.equal(result.outcome, 'fail');
  assert.equal(result.error, 'teardown: toggle reset failed 500');
  assert.ok(result.diffs.some((diff) => diff.path === 's1.teardown.dpop-nonce-mode:/conformance/dpop-nonce'
    && diff.reason === 'teardown threw: teardown: toggle reset failed 500'), JSON.stringify(result.diffs));
  assert.deepEqual(callsOf(calls), [
    ['/conformance/dpop-nonce', { required: true }], ['/conformance/dpop-nonce', { required: false }],
  ]);
});

test('(a2) reset network rejection: bare teardown diagnostic', async () => {
  const calls: ToggleCall[] = [];
  const report = await runScenarios([
    scenario('s2', [useStep('on', 'storage-fault', { enabled: true }), requestStep('probe')]),
  ], toggleHarness(calls, { networkFailurePath: '/conformance/storage-fault' }));
  const result = report.results[0]!;
  assert.equal(result.outcome, 'fail');
  assert.equal(result.error, 'teardown: toggle reset failed');
  assert.ok(result.diffs.some((diff) => diff.reason === 'teardown threw: teardown: toggle reset failed'), JSON.stringify(result.diffs));
});

test('(b) failing step after toggle-on resets even when trailing off is skipped', async () => {
  const calls: ToggleCall[] = [];
  const report = await runScenarios([
    scenario('s3', [
      useStep('on', 'dpop-nonce-mode', { required: true }),
      useStep('boom', 'boom', {}),
      useStep('off', 'dpop-nonce-mode', { required: false }),
    ]),
  ], withBoom(toggleHarness(calls)));
  assert.equal(report.results[0]!.outcome, 'fail');
  assert.match(report.results[0]!.error ?? '', /<redacted: step error>/, 'earlier step error preserved');
  assert.deepEqual(callsOf(calls), [
    ['/conformance/dpop-nonce', { required: true }], ['/conformance/dpop-nonce', { required: false }],
  ]);
});

test('(c) explicit successful off clears cleanup: no redundant finally POST', async () => {
  const calls: ToggleCall[] = [];
  const report = await runScenarios([
    scenario('s4', [
      useStep('on', 'dpop-nonce-mode', { required: true }),
      useStep('off', 'dpop-nonce-mode', { required: false }),
      requestStep('probe'),
    ]),
  ], toggleHarness(calls));
  assert.equal(report.results[0]!.outcome, 'pass');
  assert.deepEqual(callsOf(calls), [
    ['/conformance/dpop-nonce', { required: true }], ['/conformance/dpop-nonce', { required: false }],
  ]);
});

test('(d) on -> off -> re-enable -> throw resets in finally', async () => {
  const calls: ToggleCall[] = [];
  const report = await runScenarios([
    scenario('s5', [
      useStep('on1', 'dpop-nonce-mode', { required: true }),
      useStep('off', 'dpop-nonce-mode', { required: false }),
      useStep('on2', 'dpop-nonce-mode', { required: true }),
      useStep('boom', 'boom', {}),
    ]),
  ], withBoom(toggleHarness(calls)));
  assert.equal(report.results[0]!.outcome, 'fail');
  assert.equal(calls.length, 4);
  assert.deepEqual(calls[3], { path: '/conformance/dpop-nonce', body: { required: false } });
});

test('(e) multiple toggles tear down LIFO; all run even if one fails', async () => {
  const calls: ToggleCall[] = [];
  const report = await runScenarios([
    scenario('s6', [
      useStep('on1', 'dpop-nonce-mode', { required: true }),
      useStep('on2', 'storage-fault', { enabled: true }),
      requestStep('probe'),
    ]),
  ], toggleHarness(calls, { networkFailurePath: '/conformance/dpop-nonce' }));
  const result = report.results[0]!;
  assert.equal(result.outcome, 'fail');
  assert.deepEqual(calls.map((call) => call.path), [
    '/conformance/dpop-nonce', '/conformance/storage-fault',
    '/conformance/storage-fault', '/conformance/dpop-nonce',
  ]);
  assert.equal(result.error, 'teardown: toggle reset failed');
  assert.equal(result.diffs.filter((diff) => diff.path.includes('.teardown.')).length, 1);
});

test('(f) reset uses the exact configured path', async () => {
  const calls: ToggleCall[] = [];
  await runScenarios([
    scenario('s7', [useStep('on', 'dpop-nonce-mode', { required: true, path: '/conformance/custom-nonce' })]),
  ], toggleHarness(calls));
  assert.deepEqual(callsOf(calls), [
    ['/conformance/custom-nonce', { required: true }], ['/conformance/custom-nonce', { required: false }],
  ]);
});

test('(g) unresolved interpolated boolean fails closed before any toggle', async () => {
  const calls: ToggleCall[] = [];
  const report = await runScenarios([
    scenario('s8', [useStep('on', 'dpop-nonce-mode', { required: '{{on}}' })]),
  ], toggleHarness(calls));
  assert.equal(report.results[0]!.outcome, 'fail');
  assert.deepEqual(calls, []);
});
