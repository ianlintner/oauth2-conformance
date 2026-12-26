/**
 * C-V1-PROMOTE-A/10 regression guards (updated for PR #94 review round 1).
 *
 * `token-lifecycle.refresh.public-client-rotation-and-replay` is stable only
 * while its full 8-step redeem-before-replay flow, strict `$nonemptyString`
 * credential checks, exact `$notEqualCapture` inequality checks, negative error
 * `$absent` token checks, RFC 9700 §2.2.2 rotation-mode fixture scoping, and
 * additive seed client survive.
 *
 * Behavioral tests drive the loaded YAML scenario through `runScenarios`
 * directly (including `assert`-step scope coercion in `runner.ts`, raw string
 * capture checks in `compare.ts`, and `normalize.ts` token handling).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { parse as parseYaml } from 'yaml';
import { loadScenarios } from '../src/loader.js';
import { compareResponse, type ActualResponse } from '../src/compare.js';
import { normalizePayload, NORMALIZED } from '../src/normalize.js';
import { parseExpectation, type Scenario } from '../src/scenario.js';
import { runScenarios } from '../src/runner.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCENARIO_ID = 'token-lifecycle.refresh.public-client-rotation-and-replay';
const REQUIREMENT = 'RFC9700-2.2.2-public-refresh-rotated-or-bound';
const STEP_IDS = [
  'auth',
  'exchange',
  'rotate',
  'rotated-differs',
  'redeem-rotated',
  'redeemed-differs',
  'replay-old',
  'family-dead',
];

interface Step {
  id: string;
  use?: string;
  with?: Record<string, unknown>;
  request?: { path?: string; form?: Record<string, unknown> };
  expect?: { status?: number; json?: Record<string, unknown> };
  assert?: { json?: Record<string, unknown> };
  capture?: Record<string, string>;
}

async function loadPromotedScenario(): Promise<Scenario> {
  const scenarios = await loadScenarios(path.join(repoRoot, 'scenarios'));
  const found = scenarios.find((s) => s.id === SCENARIO_ID);
  assert.ok(found, `missing scenario ${SCENARIO_ID}`);
  assert.equal(found.status, 'stable', `${SCENARIO_ID} must stay stable`);
  assert.equal(found.profile, 'token-lifecycle');
  assert.deepEqual(found.requirements, [REQUIREMENT], 'requirement attribution changed');
  return found;
}

function stepById(steps: Step[], id: string): Step {
  const step = steps.find((s) => s.id === id);
  assert.ok(step, `missing step ${id} (a rotation/redeem/replay step was deleted)`);
  return step;
}

/**
 * Drive the real loaded YAML scenario through `runScenarios` with a mock SUT
 * implementing or deviating from rotation + redeem-before-replay semantics.
 */
interface MockSutOptions {
  rt1?: unknown;
  rt2?: unknown;
  rt3?: unknown;
  at1?: unknown;
  at2?: unknown;
  at3?: unknown;
  redeemStatus?: number;
  replayStatus?: number;
  replayBody?: Record<string, unknown>;
  familyDeadStatus?: number;
  familyDeadBody?: Record<string, unknown>;
}

async function runMockedScenario(opts: MockSutOptions = {}) {
  const loaded = await loadPromotedScenario();
  let tokenCall = 0;
  const seenRefreshTokens: string[] = [];

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith('/oauth/token')) {
      tokenCall += 1;
      const bodyText = typeof init?.body === 'string' ? init.body : '';
      const params = new URLSearchParams(bodyText);
      const grantType = params.get('grant_type');
      const presentedRt = params.get('refresh_token');
      if (grantType === 'refresh_token' && presentedRt !== null) {
        seenRefreshTokens.push(presentedRt);
      }
      if (tokenCall === 1) {
        return Response.json({
          access_token: 'at1' in opts ? opts.at1 : 'at-1',
          refresh_token: 'rt1' in opts ? opts.rt1 : 'rt-1',
          token_type: 'Bearer',
        });
      }
      if (tokenCall === 2) {
        return Response.json({
          access_token: 'at2' in opts ? opts.at2 : 'at-2',
          refresh_token: 'rt2' in opts ? opts.rt2 : 'rt-2',
          token_type: 'Bearer',
        });
      }
      if (tokenCall === 3) {
        const status = opts.redeemStatus ?? 200;
        if (status !== 200) return Response.json({ error: 'invalid_grant' }, { status });
        return Response.json({
          access_token: 'at3' in opts ? opts.at3 : 'at-3',
          refresh_token: 'rt3' in opts ? opts.rt3 : 'rt-3',
          token_type: 'Bearer',
        });
      }
      if (tokenCall === 4) {
        return Response.json(opts.replayBody ?? { error: 'invalid_grant' }, { status: opts.replayStatus ?? 400 });
      }
      return Response.json(opts.familyDeadBody ?? { error: 'invalid_grant' }, { status: opts.familyDeadStatus ?? 400 });
    }
    throw new Error(`unexpected URL ${url}`);
  };

  const report = await runScenarios([loaded], {
    baseUrl: 'http://sut.invalid',
    implementation: 'mock-sut',
    contract: 'test',
    fetchImpl,
    helpers: {
      'login-and-authorize': async () => ({
        status: 302,
        headers: { location: 'https://client.example/callback?code=code-1&state=s-gen' },
        body: undefined,
        redirect: {
          location: 'https://client.example/callback?code=code-1&state=s-gen',
          query: { code: 'code-1', state: 's-gen' },
          fragment: {},
        },
      }),
    },
  });

  return { report, result: report.results[0]!, seenRefreshTokens };
}

test('public-client refresh promotion keeps its stable status, 8-step redeem-before-replay flow, and §2.2.2 scoping', async () => {
  const loaded = await loadPromotedScenario();
  assert.match(loaded.title ?? '', /unbound rotation-mode/i, 'title must scope to unbound rotation-mode fixtures');
  assert.match(loaded.note ?? '', /RFC 9700 §2\.2\.2|RFC 9700 2\.2\.2/, 'note must cite RFC 9700 §2.2.2');
  assert.match(loaded.note ?? '', /sender-constrained/, 'note must explain the sender-constrained alternative');

  const steps = loaded.steps as Step[];
  assert.deepEqual(steps.map((s) => s.id), STEP_IDS, 'a rotation/redeem/replay step was removed or reordered');

  const auth = stepById(steps, 'auth');
  assert.equal(auth.use, 'login-and-authorize', 'auth must be a real login, not a placeholder');
  const authQuery = (auth.with?.query ?? {}) as Record<string, string>;
  assert.equal(authQuery.client_id, 'client-public-refresh', 'must exercise the public refresh client');
  assert.equal(authQuery.response_type, 'code');
  assert.equal(authQuery.code_challenge_method, 'S256', 'PKCE S256 must stay in the flow');
  assert.equal(authQuery.scope, 'openid read', 'refresh-eligible scopes must stay granted');
  assert.deepEqual(auth.capture, { code: 'redirect.query.code' });

  const exchange = stepById(steps, 'exchange');
  assert.equal(exchange.request?.path, '/oauth/token');
  assert.equal(exchange.request?.form?.grant_type, 'authorization_code');
  assert.equal(exchange.request?.form?.client_id, 'client-public-refresh');
  assert.ok(!JSON.stringify(exchange.request?.form ?? {}).includes('secret'), 'public client must send no client secret');
  assert.equal(exchange.expect?.status, 200);
  assert.deepEqual(exchange.expect?.json, {
    access_token: { $nonemptyString: true },
    refresh_token: { $nonemptyString: true },
    token_type: 'Bearer',
  });
  assert.deepEqual(exchange.capture, { rt: 'body.refresh_token' });

  const rotate = stepById(steps, 'rotate');
  assert.equal(rotate.request?.form?.refresh_token, '{{rt}}');
  assert.deepEqual(rotate.expect?.json, {
    access_token: { $nonemptyString: true },
    refresh_token: { $nonemptyString: true },
    token_type: 'Bearer',
  });
  assert.deepEqual(rotate.capture, { rt2: 'body.refresh_token' });

  const rotatedDiffers = stepById(steps, 'rotated-differs');
  assert.equal(rotatedDiffers.request, undefined);
  assert.deepEqual(rotatedDiffers.assert?.json, { rt2: { $notEqualCapture: ['rt2', 'rt'] } });

  const redeem = stepById(steps, 'redeem-rotated');
  assert.equal(redeem.request?.form?.refresh_token, '{{rt2}}');
  assert.equal(redeem.expect?.status, 200);
  assert.deepEqual(redeem.expect?.json, {
    access_token: { $nonemptyString: true },
    refresh_token: { $nonemptyString: true },
    token_type: 'Bearer',
  });
  assert.deepEqual(redeem.capture, { rt3: 'body.refresh_token' });

  const redeemedDiffers = stepById(steps, 'redeemed-differs');
  assert.equal(redeemedDiffers.request, undefined);
  assert.deepEqual(redeemedDiffers.assert?.json, {
    rt3: { $notEqualCapture: ['rt3', 'rt2'] },
    rt: { $notEqualCapture: ['rt3', 'rt'] },
  });

  const replay = stepById(steps, 'replay-old');
  assert.equal(replay.request?.form?.refresh_token, '{{rt}}');
  assert.equal(replay.expect?.status, 400);
  assert.deepEqual(replay.expect?.json, {
    error: 'invalid_grant',
    access_token: { $absent: true },
    refresh_token: { $absent: true },
  });

  const familyDead = stepById(steps, 'family-dead');
  assert.equal(familyDead.request?.form?.refresh_token, '{{rt3}}', 'family-dead must present the latest redeemed descendant');
  assert.equal(familyDead.expect?.status, 400);
  assert.deepEqual(familyDead.expect?.json, {
    error: 'invalid_grant',
    access_token: { $absent: true },
    refresh_token: { $absent: true },
  });
});

test('runScenarios passes distinct rotated tokens including prefix-overlapping, numeric, and leading-zero strings', async () => {
  for (const [label, rt1, rt2, rt3] of [
    ['ordinary', 'rt-1', 'rt-2', 'rt-3'],
    ['prefix-overlap', 'old', 'old-new', 'old-new-next'],
    ['numeric-string', 'old', '1234', '5678'],
    ['leading-zero', '1', '01', '001'],
  ] as const) {
    const { result, seenRefreshTokens } = await runMockedScenario({ rt1, rt2, rt3 });
    assert.equal(result.outcome, 'pass', `${label}: ${JSON.stringify(result.diffs)}`);
    assert.deepEqual(seenRefreshTokens, [rt1, rt2, rt1, rt3], `${label}: expected rotate(rt1), redeem(rt2), replay(rt1), family-dead(rt3)`);
  }
});

test('runScenarios fails closed on unrotated tokens including JSON-array-shaped "[]" and repeated rt2/rt1', async () => {
  for (const [label, rt1, rt2, rt3, expectedPath] of [
    ['identical-rt1-rt2', 'rt-1', 'rt-1', 'rt-3', 'rotated-differs.rt2'],
    ['json-array-shaped', '[]', '[]', 'rt-3', 'rotated-differs.rt2'],
    ['identical-rt2-rt3', 'rt-1', 'rt-2', 'rt-2', 'redeemed-differs.rt3'],
    ['cycled-back-to-rt1', 'rt-1', 'rt-2', 'rt-1', 'redeemed-differs.rt'],
  ] as const) {
    const { result } = await runMockedScenario({ rt1, rt2, rt3 });
    assert.equal(result.outcome, 'fail', `${label} must fail`);
    assert.ok(result.diffs?.some((d) => d.path === expectedPath), `${label}: expected diff at ${expectedPath}, got ${JSON.stringify(result.diffs)}`);
  }
});

test('runScenarios rejects non-string, empty, and whitespace-only access_token / refresh_token values', async () => {
  const badValues: Array<[string, unknown]> = [
    ['null', null],
    ['empty-object', {}],
    ['nonempty-object', { a: 1 }],
    ['nonempty-array', ['x']],
    ['boolean-true', true],
    ['number', 1234],
    ['empty-string', ''],
    ['whitespace-only', '   '],
  ];
  for (const [label, bad] of badValues) {
    const badAt1 = await runMockedScenario({ at1: bad });
    assert.equal(badAt1.result.outcome, 'fail', `exchange access_token=${label} must fail`);
    const badRt1 = await runMockedScenario({ rt1: bad });
    assert.equal(badRt1.result.outcome, 'fail', `exchange refresh_token=${label} must fail`);
    const badAt2 = await runMockedScenario({ at2: bad });
    assert.equal(badAt2.result.outcome, 'fail', `rotate access_token=${label} must fail`);
    const badRt2 = await runMockedScenario({ rt2: bad });
    assert.equal(badRt2.result.outcome, 'fail', `rotate refresh_token=${label} must fail`);
    const badAt3 = await runMockedScenario({ at3: bad });
    assert.equal(badAt3.result.outcome, 'fail', `redeem-rotated access_token=${label} must fail`);
    const badRt3 = await runMockedScenario({ rt3: bad });
    assert.equal(badRt3.result.outcome, 'fail', `redeem-rotated refresh_token=${label} must fail`);
  }
});

test('runScenarios fails when rotated token cannot be redeemed, replay succeeds, replay leaks tokens, or descendant stays live', async () => {
  const unusableRt2 = await runMockedScenario({ redeemStatus: 400 });
  assert.equal(unusableRt2.result.outcome, 'fail', 'unusable rt2 must fail redeem-rotated before replay');
  assert.ok(unusableRt2.result.diffs?.some((d) => d.path === 'redeem-rotated.status'));

  const replayAccepted = await runMockedScenario({ replayStatus: 200, replayBody: { access_token: 'leaked', refresh_token: 'leaked' } });
  assert.equal(replayAccepted.result.outcome, 'fail', 'accepted replay must fail');
  assert.ok(replayAccepted.result.diffs?.some((d) => d.path === 'replay-old.status'));
  assert.ok(replayAccepted.result.diffs?.some((d) => d.path === 'replay-old.access_token'));
  assert.ok(replayAccepted.result.diffs?.some((d) => d.path === 'replay-old.refresh_token'));

  const replayLeaksToken = await runMockedScenario({ replayStatus: 400, replayBody: { error: 'invalid_grant', access_token: 'secret-leak' } });
  assert.equal(replayLeaksToken.result.outcome, 'fail', '400 replay response leaking access_token must fail');
  assert.ok(replayLeaksToken.result.diffs?.some((d) => d.path === 'replay-old.access_token'));
  assert.ok(!JSON.stringify(replayLeaksToken.result.diffs).includes('secret-leak'), 'leaked token must be redacted');

  const descendantLive = await runMockedScenario({ familyDeadStatus: 200, familyDeadBody: { access_token: 'at-4', refresh_token: 'rt-4' } });
  assert.equal(descendantLive.result.outcome, 'fail', 'surviving descendant rt3 after replay must fail');
  assert.ok(descendantLive.result.diffs?.some((d) => d.path === 'family-dead.status'));
});

test('$notEqualCapture and $nonemptyString unit edge cases fail closed and normalize rejects whitespace-only tokens', () => {
  // normalizePayload keeps whitespace-only token fields unnormalized
  assert.equal((normalizePayload({ access_token: 'abc' }) as Record<string, unknown>).access_token, NORMALIZED);
  assert.equal((normalizePayload({ access_token: '   ' }) as Record<string, unknown>).access_token, '   ');
  assert.equal((normalizePayload({ refresh_token: '\t\n' }) as Record<string, unknown>).refresh_token, '\t\n');

  // $nonemptyString rejects non-strings and whitespace even inside normalized token fields
  const neExpect = parseExpectation({ status: 200, json: { access_token: { $nonemptyString: true } } }, 'expect');
  assert.deepEqual(compareResponse(neExpect, { status: 200, headers: {}, body: { access_token: 'ok' } }), []);
  for (const bad of ['', '  ', null, 42, true, {}, ['x'], undefined]) {
    const diffs = compareResponse(neExpect, { status: 200, headers: {}, body: { access_token: bad } });
    assert.ok(diffs.length > 0, `expected failure for ${JSON.stringify(bad)}`);
  }

  // $notEqualCapture requires both captures present and strictly unequal raw strings
  const cmpExpect = parseExpectation({ status: 200, json: { b: { $notEqualCapture: ['b', 'a'] } } }, 'expect');
  const actual: ActualResponse = { status: 200, headers: {}, body: { b: 'placeholder' } };
  assert.deepEqual(compareResponse(cmpExpect, actual, new Map([['a', '1'], ['b', '01']])), []);
  assert.deepEqual(compareResponse(cmpExpect, actual, new Map([['a', 'old'], ['b', 'old-new']])), []);
  const sameDiffs = compareResponse(cmpExpect, actual, new Map([['a', '[]'], ['b', '[]']]));
  assert.equal(sameDiffs.length, 1);
  assert.equal(sameDiffs[0]?.expected, '$notEqualCapture');
  assert.equal(sameDiffs[0]?.actual, '<redacted>');
  const missingDiffs = compareResponse(cmpExpect, actual, new Map([['b', 'rt-2']]));
  assert.equal(missingDiffs.length, 1);
  assert.match(missingDiffs[0]?.reason ?? '', /two present captures/);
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

test('committed dual-SUT evidence reports pass with 8 steps and pin current scenario/seed digests', async () => {
  const evDir = path.join(repoRoot, 'docs', 'evidence', 'public-client-rotation-and-replay');
  const sourceMd = await readFile(path.join(evDir, 'SOURCE.md'), 'utf8');
  const seedSha = createHash('sha256').update(await readFile(path.join(repoRoot, 'examples', 'seed.yaml'))).digest('hex');
  const scenarioPath = path.join(repoRoot, 'scenarios', 'token-lifecycle', 'refresh', 'public-client-rotation-and-replay.yaml');
  const scenarioSha = createHash('sha256').update(await readFile(scenarioPath)).digest('hex');
  assert.ok(sourceMd.includes(seedSha), 'SOURCE.md must pin the current examples/seed.yaml SHA-256');
  assert.ok(sourceMd.includes(scenarioSha), 'SOURCE.md must pin the current scenario SHA-256');
  assert.ok(sourceMd.includes('d63ffc64d50947c6db1eb40d4425ec67d7419f8f'));
  assert.ok(sourceMd.includes('a794e7e179930075ae02d38cebadcb5e81293507'));

  for (const file of ['rust-public-refresh-only.json', 'python-public-refresh-only.json']) {
    const report = JSON.parse(await readFile(path.join(evDir, file), 'utf8')) as {
      verdict: string;
      executed: number;
      passed: number;
      failed: number;
      deferred: number;
      results: Array<{ id: string; status: string; outcome: string; steps: number }>;
    };
    assert.equal(report.verdict, 'pass', `${file} verdict`);
    assert.equal(report.executed, 1, `${file} executed`);
    assert.equal(report.passed, 1, `${file} passed`);
    assert.equal(report.failed, 0, `${file} failed`);
    assert.equal(report.deferred, 0, `${file} deferred`);
    assert.equal(report.results[0]?.id, SCENARIO_ID);
    assert.equal(report.results[0]?.status, 'stable');
    assert.equal(report.results[0]?.outcome, 'pass');
    assert.equal(report.results[0]?.steps, 8);
  }

  for (const [file, expectedPassed, expectedDeferred] of [
    ['rust-token-lifecycle.json', 38, 0],
    ['python-token-lifecycle.json', 37, 1],
  ] as const) {
    const report = JSON.parse(await readFile(path.join(evDir, file), 'utf8')) as {
      verdict: string;
      executed: number;
      passed: number;
      failed: number;
      deferred: number;
      results: Array<{ id: string; outcome: string; steps?: number }>;
    };
    assert.equal(report.verdict, 'pass', `${file} verdict`);
    assert.equal(report.executed, 38, `${file} executed`);
    assert.equal(report.passed, expectedPassed, `${file} passed`);
    assert.equal(report.failed, 0, `${file} failed`);
    assert.equal(report.deferred, expectedDeferred, `${file} deferred`);
    const entry = report.results.find((r) => r.id === SCENARIO_ID);
    assert.equal(entry?.outcome, 'pass', `${file} scenario outcome`);
    assert.equal(entry?.steps, 8, `${file} scenario steps`);
  }
});
