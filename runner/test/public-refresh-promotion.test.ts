/**
 * C-V1-PROMOTE-A/10 regression guards.
 *
 * `token-lifecycle.refresh.public-client-rotation-and-replay` is stable only
 * while its full flow and every security assertion survive. A later edit that
 * resets it to draft, deletes the replay/family-revocation steps, drops the
 * `$notContains` rotation difference check, or weakens the seed client must
 * turn CI red — the coverage-gate membership check alone would pass a draft.
 *
 * The rotation-difference matcher is exercised through the real
 * `assert`-step comparison path (`compareResponse`'s `$notContains` branch),
 * not just grepped in YAML, so a matcher regression is caught too.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';
import { parse as parseYaml } from 'yaml';
import { loadScenarios } from '../src/loader.js';
import { compareResponse, type ActualResponse } from '../src/compare.js';
import { parseExpectation } from '../src/scenario.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCENARIO_ID = 'token-lifecycle.refresh.public-client-rotation-and-replay';
const REQUIREMENT = 'RFC9700-2.2.2-public-refresh-rotated-or-bound';
const STEP_IDS = ['auth', 'exchange', 'rotate', 'rotated-differs', 'replay-old', 'family-dead'];

interface Step {
  id: string;
  use?: string;
  with?: Record<string, unknown>;
  request?: { path?: string; form?: Record<string, unknown> };
  expect?: { status?: number; json?: Record<string, unknown> };
  assert?: { json?: Record<string, unknown> };
  capture?: Record<string, string>;
}

async function scenario(): Promise<Step[]> {
  const scenarios = await loadScenarios(path.join(repoRoot, 'scenarios'));
  const found = scenarios.find((s) => s.id === SCENARIO_ID);
  assert.ok(found, `missing scenario ${SCENARIO_ID}`);
  assert.equal(found.status, 'stable', `${SCENARIO_ID} must stay stable`);
  assert.equal(found.profile, 'token-lifecycle');
  assert.deepEqual(found.requirements, [REQUIREMENT], 'requirement attribution changed');
  return found.steps as Step[];
}

function stepById(steps: Step[], id: string): Step {
  const step = steps.find((s) => s.id === id);
  assert.ok(step, `missing step ${id} (a negative/rotation step was deleted)`);
  return step;
}

test('public-client refresh promotion keeps its stable status, six-step flow and PKCE code exchange', async () => {
  const steps = await scenario();
  assert.deepEqual(steps.map((s) => s.id), STEP_IDS, 'a replay/rotation step was removed or reordered');

  const auth = stepById(steps, 'auth');
  assert.equal(auth.use, 'login-and-authorize', 'auth must be a real login, not a placeholder');
  const authQuery = (auth.with?.query ?? {}) as Record<string, string>;
  assert.equal(authQuery.client_id, 'client-public-refresh', 'must exercise the new public client');
  assert.equal(authQuery.response_type, 'code');
  assert.equal(authQuery.code_challenge_method, 'S256', 'PKCE S256 must stay in the flow');
  assert.equal(authQuery.scope, 'openid read', 'refresh-eligible scopes must stay granted');
  assert.deepEqual(auth.capture, { code: 'redirect.query.code' });

  const exchange = stepById(steps, 'exchange');
  assert.equal(exchange.request?.path, '/oauth/token');
  assert.equal(exchange.request?.form?.grant_type, 'authorization_code');
  assert.equal(exchange.request?.form?.client_id, 'client-public-refresh');
  assert.ok(!JSON.stringify(exchange.request?.form ?? {}).includes('secret'), 'public client must send no client secret');
  assert.equal(exchange.expect?.status, 200, 'code exchange must stay a positive control');
  assert.deepEqual(exchange.capture, { rt: 'body.refresh_token' });
});

test('the rotation response pins a fresh access token and the rotated-differs assert pins rt2 != rt', async () => {
  const steps = await scenario();
  const rotate = stepById(steps, 'rotate');
  assert.equal(rotate.request?.form?.grant_type, 'refresh_token');
  assert.equal(rotate.request?.form?.refresh_token, '{{rt}}', 'rotation must consume the captured rt');
  assert.equal(rotate.expect?.status, 200, 'rotation must stay a positive control');
  assert.equal(rotate.expect?.json?.access_token, 'x', 'a fresh access_token member must be present');
  assert.equal(rotate.expect?.json?.refresh_token, 'x', 'a rotated refresh_token member must be present');
  assert.deepEqual(rotate.capture, { rt2: 'body.refresh_token' });

  const differs = stepById(steps, 'rotated-differs');
  assert.equal(differs.request, undefined, 'rotation difference is an assert-only step');
  assert.deepEqual(differs.assert?.json, { rt2: { $notContains: ['{{rt}}'] } }, 'the rt2 != rt guard was weakened');
});

test('replay and family-revocation steps still assert 400 invalid_grant', async () => {
  const steps = await scenario();
  for (const [stepId, token] of [['replay-old', '{{rt}}'], ['family-dead', '{{rt2}}']] as const) {
    const step = stepById(steps, stepId);
    assert.equal(step.request?.path, '/oauth/token');
    assert.equal(step.request?.form?.grant_type, 'refresh_token');
    assert.equal(step.request?.form?.refresh_token, token);
    assert.equal(step.expect?.status, 400, `${stepId} must reject`);
    assert.deepEqual(step.expect?.json, { error: 'invalid_grant' }, `${stepId} must name invalid_grant`);
  }
});

/** Drive the same expect/assert comparison path the runner uses for this step. */
function rotationDiff(rt: string, rt2: string) {
  const expect = parseExpectation({ status: 200, json: { rt2: { $notContains: ['{{rt}}'] } } }, 'expect');
  const scope = new Map<string, string>([['rt', rt]]);
  const actual: ActualResponse = { status: 200, headers: {}, body: { rt2 } };
  return compareResponse(expect, actual, scope);
}

test('the $notContains rotation guard fails closed on an unrotated token and passes on a distinct one', async () => {
  await scenario(); // keep the behavioural guard tied to the promoted scenario
  assert.ok(rotationDiff('rt-1', 'rt-1').some((d) => d.path === 'rt2' && /forbidden/.test(d.reason)), 'reused token must fail');
  assert.deepEqual(rotationDiff('rt-1', 'rt-2'), [], 'a genuinely rotated token must pass');
});

test('the canonical seed keeps the public refresh client and auto-approval additive', async () => {
  const seed = parseYaml(await readFile(path.join(repoRoot, 'examples', 'seed.yaml'), 'utf8')) as {
    seed_version: number;
    clients: Array<Record<string, unknown>>;
    users: Array<{ username: string; auto_approve_clients: string[] }>;
  };
  assert.equal(seed.seed_version, 1, 'seed stays v1-compatible');
  const client = seed.clients.find((c) => c.client_id === 'client-public-refresh');
  assert.ok(client, 'client-public-refresh must stay in the canonical seed');
  assert.equal(client.public, true);
  assert.equal(client.token_endpoint_auth_method, 'none');
  assert.ok(!('client_secret' in client), 'the seeded public client must carry no secret');
  assert.deepEqual(client.redirect_uris, ['https://client.example/callback']);
  assert.deepEqual(client.grant_types, ['authorization_code', 'refresh_token']);
  assert.deepEqual(client.scopes, ['openid', 'read']);
  const alice = seed.users.find((u) => u.username === 'alice');
  assert.ok(alice?.auto_approve_clients.includes('client-public-refresh'), 'headless flow needs consent skipped');
});
