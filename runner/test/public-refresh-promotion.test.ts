/**
 * C-V1-PROMOTE-A/10 regression guards (updated for PR #94 review rounds 1 and 2).
 *
 * `token-lifecycle.refresh.public-client-rotation-and-replay` is stable and
 * explicitly gated by `--sut-config publicRefreshRotation: {}` (`requiresConfig`)
 * so deployments satisfying the disjunctive RFC 9700 §2.2.2 MUST solely via
 * sender-constrained refresh tokens defer instead of failing the profile verdict.
 *
 * When enabled, the 16-step scenario runs:
 *   - Chain A (`ctrl-*`): positive control proving generation-1/2/3 refresh
 *     tokens are active and redeemable without replay (`ctrl_rt3` -> 200).
 *   - Chain B: redeem-before-replay (`rt2` -> `rt3`), replay `rt` (`400
 *     invalid_grant`, no tokens), and verify `rt3` is revoked (`400
 *     invalid_grant`, no tokens).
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
import { parseExpectation, parseScenario, type Scenario } from '../src/scenario.js';
import { runScenarios } from '../src/runner.js';
import { parseSutConfig, type SutRuntime } from '../src/sut-runtime.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCENARIO_ID = 'token-lifecycle.refresh.public-client-rotation-and-replay';
const REQUIREMENT = 'RFC9700-2.2.2-public-refresh-rotated-or-bound';
const STEP_IDS = [
  'ctrl-auth',
  'ctrl-exchange',
  'ctrl-rotate',
  'ctrl-rotated-differs',
  'ctrl-redeem-rotated',
  'ctrl-redeemed-differs',
  'ctrl-descendant-active',
  'ctrl-descendant-differs',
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
  assert.deepEqual(found.requiresConfig, ['publicRefreshRotation'], 'scenario must gate on publicRefreshRotation');
  return found;
}

function stepById(steps: Step[], id: string): Step {
  const step = steps.find((s) => s.id === id);
  assert.ok(step, `missing step ${id}`);
  return step;
}

const loginStub = async () => ({
  status: 302,
  headers: { location: 'https://client.example/callback?code=code-1&state=s-gen' },
  body: undefined,
  redirect: {
    location: 'https://client.example/callback?code=code-1&state=s-gen',
    query: { code: 'code-1', state: 's-gen' },
    fragment: {},
  },
});

interface MockSutOptions {
  sut?: SutRuntime | undefined;
  senderConstrainedOnly?: boolean;
  neverActivateGen3?: boolean;
  ctrlRt1?: unknown;
  ctrlRt2?: unknown;
  ctrlRt3?: unknown;
  ctrlRt4?: unknown;
  ctrlAt1?: unknown;
  ctrlAt2?: unknown;
  ctrlAt3?: unknown;
  ctrlAt4?: unknown;
  rt1?: unknown;
  rt2?: unknown;
  rt3?: unknown;
  at1?: unknown;
  at2?: unknown;
  at3?: unknown;
  ctrlRedeemStatus?: number;
  ctrlDescendantStatus?: number;
  redeemStatus?: number;
  replayStatus?: number;
  replayBody?: Record<string, unknown>;
  familyDeadStatus?: number;
  familyDeadBody?: Record<string, unknown>;
  extraScenarios?: Scenario[];
}

async function runMockedScenario(opts: MockSutOptions = {}) {
  const loaded = await loadPromotedScenario();
  const sut = 'sut' in opts ? opts.sut : { publicRefreshRotation: {} };
  let tokenCall = 0;
  let authCall = 0;
  const seenRefreshTokens: string[] = [];

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith('/ok')) {
      return Response.json({ ok: true });
    }
    if (url.endsWith('/oauth/token')) {
      tokenCall += 1;
      const bodyText = typeof init?.body === 'string' ? init.body : '';
      const params = new URLSearchParams(bodyText);
      const grantType = params.get('grant_type');
      const presentedRt = params.get('refresh_token');
      if (grantType === 'refresh_token' && presentedRt !== null) {
        seenRefreshTokens.push(presentedRt);
        if (opts.senderConstrainedOnly) {
          return Response.json({ error: 'invalid_dpop_proof' }, { status: 400 });
        }
      }

      // Chain A (positive control): tokenCall 1..4
      if (tokenCall === 1) {
        return Response.json({
          access_token: 'ctrlAt1' in opts ? opts.ctrlAt1 : 'ctrl-at-1',
          refresh_token: 'ctrlRt1' in opts ? opts.ctrlRt1 : 'ctrl-rt-1',
          token_type: 'Bearer',
        });
      }
      if (tokenCall === 2) {
        return Response.json({
          access_token: 'ctrlAt2' in opts ? opts.ctrlAt2 : 'ctrl-at-2',
          refresh_token: 'ctrlRt2' in opts ? opts.ctrlRt2 : 'ctrl-rt-2',
          token_type: 'Bearer',
        });
      }
      if (tokenCall === 3) {
        const status = opts.ctrlRedeemStatus ?? 200;
        if (status !== 200) return Response.json({ error: 'invalid_grant' }, { status });
        return Response.json({
          access_token: 'ctrlAt3' in opts ? opts.ctrlAt3 : 'ctrl-at-3',
          refresh_token: 'ctrlRt3' in opts ? opts.ctrlRt3 : 'ctrl-rt-3',
          token_type: 'Bearer',
        });
      }
      if (tokenCall === 4) {
        if (opts.neverActivateGen3) {
          return Response.json({ error: 'invalid_grant' }, { status: 400 });
        }
        const status = opts.ctrlDescendantStatus ?? 200;
        if (status !== 200) return Response.json({ error: 'invalid_grant' }, { status });
        return Response.json({
          access_token: 'ctrlAt4' in opts ? opts.ctrlAt4 : 'ctrl-at-4',
          refresh_token: 'ctrlRt4' in opts ? opts.ctrlRt4 : 'ctrl-rt-4',
          token_type: 'Bearer',
        });
      }

      // Chain B (replay + revocation): tokenCall 5..9
      if (tokenCall === 5) {
        return Response.json({
          access_token: 'at1' in opts ? opts.at1 : 'at-1',
          refresh_token: 'rt1' in opts ? opts.rt1 : 'rt-1',
          token_type: 'Bearer',
        });
      }
      if (tokenCall === 6) {
        return Response.json({
          access_token: 'at2' in opts ? opts.at2 : 'at-2',
          refresh_token: 'rt2' in opts ? opts.rt2 : 'rt-2',
          token_type: 'Bearer',
        });
      }
      if (tokenCall === 7) {
        const status = opts.redeemStatus ?? 200;
        if (status !== 200) return Response.json({ error: 'invalid_grant' }, { status });
        return Response.json({
          access_token: 'at3' in opts ? opts.at3 : 'at-3',
          refresh_token: 'rt3' in opts ? opts.rt3 : 'rt-3',
          token_type: 'Bearer',
        });
      }
      if (tokenCall === 8) {
        return Response.json(opts.replayBody ?? { error: 'invalid_grant' }, { status: opts.replayStatus ?? 400 });
      }
      if (opts.neverActivateGen3) {
        return Response.json({ error: 'invalid_grant' }, { status: 400 });
      }
      return Response.json(opts.familyDeadBody ?? { error: 'invalid_grant' }, { status: opts.familyDeadStatus ?? 400 });
    }
    throw new Error(`unexpected URL ${url}`);
  };

  const report = await runScenarios([...(opts.extraScenarios ?? []), loaded], {
    baseUrl: 'http://sut.invalid',
    implementation: 'mock-sut',
    contract: 'test',
    fetchImpl,
    ...(sut !== undefined ? { sut } : {}),
    helpers: {
      'login-and-authorize': async () => {
        authCall += 1;
        const code = `code-${authCall}`;
        return {
          ...await loginStub(),
          headers: { location: `https://client.example/callback?code=${code}` },
          redirect: {
            location: `https://client.example/callback?code=${code}`,
            query: { code },
            fragment: {},
          },
        };
      },
    },
  });

  const result = report.results.find((r) => r.id === SCENARIO_ID)!;
  return { report, result, seenRefreshTokens, tokenCall };
}

test('public-client refresh promotion keeps stable status, requiresConfig gating, and 16-step positive-control + replay flow', async () => {
  const loaded = await loadPromotedScenario();
  assert.match(loaded.title ?? '', /unbound rotation-mode/i);
  assert.match(loaded.note ?? '', /RFC 9700 §2\.2\.2|RFC 9700 2\.2\.2/);
  assert.match(loaded.note ?? '', /publicRefreshRotation/);
  assert.match(loaded.note ?? '', /sender-constrained/);

  const steps = loaded.steps as Step[];
  assert.deepEqual(steps.map((s) => s.id), STEP_IDS);

  for (const [authId, codeVar, clientId] of [
    ['ctrl-auth', 'ctrl_code', 'client-public-refresh'],
    ['auth', 'code', 'client-public-refresh'],
  ] as const) {
    const auth = stepById(steps, authId);
    assert.equal(auth.use, 'login-and-authorize');
    const authQuery = (auth.with?.query ?? {}) as Record<string, string>;
    assert.equal(authQuery.client_id, clientId);
    assert.equal(authQuery.response_type, 'code');
    assert.equal(authQuery.code_challenge_method, 'S256');
    assert.equal(authQuery.scope, 'openid read');
    assert.deepEqual(auth.capture, { [codeVar]: 'redirect.query.code' });
  }

  for (const id of ['ctrl-exchange', 'ctrl-rotate', 'ctrl-redeem-rotated', 'ctrl-descendant-active', 'exchange', 'rotate', 'redeem-rotated']) {
    const step = stepById(steps, id);
    assert.equal(step.request?.path, '/oauth/token');
    assert.ok(!JSON.stringify(step.request?.form ?? {}).includes('secret'));
    assert.equal(step.expect?.status, 200);
    assert.deepEqual(step.expect?.json, {
      access_token: { $nonemptyString: true },
      refresh_token: { $nonemptyString: true },
      token_type: 'Bearer',
    });
  }

  assert.deepEqual(stepById(steps, 'ctrl-rotated-differs').assert?.json, {
    ctrl_rt2: { $notEqualCapture: ['ctrl_rt2', 'ctrl_rt'] },
  });
  assert.deepEqual(stepById(steps, 'ctrl-redeemed-differs').assert?.json, {
    ctrl_rt3: { $notEqualCapture: ['ctrl_rt3', 'ctrl_rt2'] },
    ctrl_rt: { $notEqualCapture: ['ctrl_rt3', 'ctrl_rt'] },
  });
  assert.deepEqual(stepById(steps, 'ctrl-descendant-differs').assert?.json, {
    ctrl_rt4: { $notEqualCapture: ['ctrl_rt4', 'ctrl_rt3'] },
    ctrl_rt2: { $notEqualCapture: ['ctrl_rt4', 'ctrl_rt2'] },
    ctrl_rt: { $notEqualCapture: ['ctrl_rt4', 'ctrl_rt'] },
  });
  assert.deepEqual(stepById(steps, 'rotated-differs').assert?.json, {
    rt2: { $notEqualCapture: ['rt2', 'rt'] },
  });
  assert.deepEqual(stepById(steps, 'redeemed-differs').assert?.json, {
    rt3: { $notEqualCapture: ['rt3', 'rt2'] },
    rt: { $notEqualCapture: ['rt3', 'rt'] },
  });

  for (const id of ['replay-old', 'family-dead']) {
    const step = stepById(steps, id);
    assert.equal(step.expect?.status, 400);
    assert.deepEqual(step.expect?.json, {
      error: 'invalid_grant',
      access_token: { $absent: true },
      refresh_token: { $absent: true },
    });
  }
  assert.equal(stepById(steps, 'family-dead').request?.form?.refresh_token, '{{rt3}}');
});

test('requiresConfig gates sender-constrained-only deployments without failing profile verdicts', async () => {
  assert.deepEqual(await parseSutConfig('publicRefreshRotation: {}', '/tmp'), { publicRefreshRotation: {} });
  await assert.rejects(parseSutConfig('publicRefreshRotation: { extra: true }', '/tmp'), /publicRefreshRotation: unknown key/);
  await assert.rejects(parseSutConfig('publicRefreshRotation: true', '/tmp'), /publicRefreshRotation must be an object/);

  const baseScenario = {
    id: 'test.mode.sample',
    requirements: ['RFC9700-2.2.2-public-refresh-rotated-or-bound'],
    profile: 'token-lifecycle',
    status: 'stable',
    steps: [{ id: 's1', request: { method: 'GET', path: '/ok' }, expect: { status: 200 } }],
  };
  assert.deepEqual(parseScenario({ ...baseScenario, requiresConfig: ['publicRefreshRotation'] }).requiresConfig, ['publicRefreshRotation']);
  assert.throws(() => parseScenario({ ...baseScenario, requiresConfig: [] }), /nonempty/);
  assert.throws(() => parseScenario({ ...baseScenario, requiresConfig: ['unknownKey'] }), /unknown key/);
  assert.throws(() => parseScenario({ ...baseScenario, requiresConfig: ['publicRefreshRotation', 'publicRefreshRotation'] }), /duplicate key/);

  // Unconfigured isolated run defers cleanly with 0 steps; verdict stays fail because no stable scenario executed.
  const unconfiguredSolo = await runMockedScenario({ sut: undefined, senderConstrainedOnly: true });
  assert.equal(unconfiguredSolo.result.outcome, 'deferred');
  assert.equal(unconfiguredSolo.result.steps, 0);
  assert.deepEqual(unconfiguredSolo.result.diffs, []);
  assert.equal(unconfiguredSolo.tokenCall, 0, 'unconfigured run must not hit /oauth/token');
  assert.match(unconfiguredSolo.result.note ?? '', /publicRefreshRotation/);
  assert.equal(unconfiguredSolo.report.failed, 0);
  assert.equal(unconfiguredSolo.report.deferred, 1);
  assert.equal(unconfiguredSolo.report.verdict, 'fail');

  // Unconfigured profile run with another passing stable scenario passes the profile verdict.
  const sibling = parseScenario({
    id: 'test.sibling.ok',
    requirements: ['RFC9700-2.2.2-public-refresh-rotated-or-bound'],
    profile: 'token-lifecycle',
    status: 'stable',
    steps: [{ id: 'ok', request: { method: 'GET', path: '/ok' }, expect: { status: 200 } }],
  });
  const unconfiguredProfile = await runMockedScenario({
    sut: {},
    senderConstrainedOnly: true,
    extraScenarios: [sibling],
  });
  assert.equal(unconfiguredProfile.result.outcome, 'deferred');
  assert.equal(unconfiguredProfile.report.failed, 0);
  assert.equal(unconfiguredProfile.report.deferred, 1);
  assert.equal(unconfiguredProfile.report.passed, 1);
  assert.equal(unconfiguredProfile.report.verdict, 'pass');

  // Explicitly configured rotation mode against a sender-constrained-only SUT MUST fail closed.
  const configuredFail = await runMockedScenario({ sut: { publicRefreshRotation: {} }, senderConstrainedOnly: true });
  assert.equal(configuredFail.result.outcome, 'fail');
  assert.equal(configuredFail.report.verdict, 'fail');
  assert.ok(configuredFail.result.diffs.some((d) => d.path === 'ctrl-rotate.status'));
});

test('stateful mock that never activates generation-3 tokens fails the positive control', async () => {
  const { result, report } = await runMockedScenario({ neverActivateGen3: true });
  assert.equal(result.outcome, 'fail');
  assert.equal(report.verdict, 'fail');
  assert.ok(result.diffs.some((d) => d.path === 'ctrl-descendant-active.status'), `expected ctrl-descendant-active.status failure, got ${JSON.stringify(result.diffs)}`);
});

test('runScenarios passes distinct rotated tokens including prefix-overlapping, numeric, and leading-zero strings', async () => {
  for (const [label, ctrl, chain] of [
    ['ordinary', ['c-1', 'c-2', 'c-3', 'c-4'], ['rt-1', 'rt-2', 'rt-3']],
    ['prefix-overlap', ['c', 'c-2', 'c-2-3', 'c-2-3-4'], ['old', 'old-new', 'old-new-next']],
    ['numeric-string', ['c', '10', '20', '30'], ['old', '1234', '5678']],
    ['leading-zero', ['1', '01', '001', '0001'], ['2', '02', '002']],
  ] as const) {
    const { result, seenRefreshTokens } = await runMockedScenario({
      ctrlRt1: ctrl[0], ctrlRt2: ctrl[1], ctrlRt3: ctrl[2], ctrlRt4: ctrl[3],
      rt1: chain[0], rt2: chain[1], rt3: chain[2],
    });
    assert.equal(result.outcome, 'pass', `${label}: ${JSON.stringify(result.diffs)}`);
    assert.equal(result.steps, 16);
    assert.deepEqual(seenRefreshTokens, [ctrl[0], ctrl[1], ctrl[2], chain[0], chain[1], chain[0], chain[2]]);
  }
});

test('runScenarios fails closed on unrotated tokens including JSON-array-shaped "[]" and repeated captures', async () => {
  for (const [label, opts, expectedPath] of [
    ['ctrl-identical', { ctrlRt1: 'c1', ctrlRt2: 'c1' }, 'ctrl-rotated-differs.ctrl_rt2'],
    ['ctrl-json-array', { ctrlRt1: '[]', ctrlRt2: '[]' }, 'ctrl-rotated-differs.ctrl_rt2'],
    ['ctrl-cycle-rt3', { ctrlRt1: 'c1', ctrlRt2: 'c2', ctrlRt3: 'c1' }, 'ctrl-redeemed-differs.ctrl_rt'],
    ['ctrl-cycle-rt4', { ctrlRt1: 'c1', ctrlRt2: 'c2', ctrlRt3: 'c3', ctrlRt4: 'c2' }, 'ctrl-descendant-differs.ctrl_rt2'],
    ['identical-rt1-rt2', { rt1: 'rt-1', rt2: 'rt-1' }, 'rotated-differs.rt2'],
    ['json-array-shaped', { rt1: '[]', rt2: '[]' }, 'rotated-differs.rt2'],
    ['identical-rt2-rt3', { rt1: 'rt-1', rt2: 'rt-2', rt3: 'rt-2' }, 'redeemed-differs.rt3'],
    ['cycled-back-to-rt1', { rt1: 'rt-1', rt2: 'rt-2', rt3: 'rt-1' }, 'redeemed-differs.rt'],
  ] as const) {
    const { result } = await runMockedScenario(opts);
    assert.equal(result.outcome, 'fail', `${label} must fail`);
    assert.ok(result.diffs.some((d) => d.path === expectedPath), `${label}: expected diff at ${expectedPath}, got ${JSON.stringify(result.diffs)}`);
  }
});

test('runScenarios rejects non-string, empty, and whitespace-only access_token / refresh_token values on every issuance step', async () => {
  const badValues: Array<[string, unknown]> = [
    ['null', null],
    ['empty-object', {}],
    ['nonempty-array', ['x']],
    ['boolean-true', true],
    ['number', 1234],
    ['empty-string', ''],
    ['whitespace-only', '   '],
  ];
  const fields: Array<keyof MockSutOptions> = [
    'ctrlAt1', 'ctrlRt1', 'ctrlAt2', 'ctrlRt2', 'ctrlAt3', 'ctrlRt3', 'ctrlAt4', 'ctrlRt4',
    'at1', 'rt1', 'at2', 'rt2', 'at3', 'rt3',
  ];
  for (const [label, bad] of badValues) {
    for (const field of fields) {
      const res = await runMockedScenario({ [field]: bad });
      assert.equal(res.result.outcome, 'fail', `${field}=${label} must fail`);
    }
  }
});

test('runScenarios fails when rotated tokens cannot be redeemed, replay succeeds, replay leaks tokens, or descendant stays live', async () => {
  const unusableCtrlRt2 = await runMockedScenario({ ctrlRedeemStatus: 400 });
  assert.equal(unusableCtrlRt2.result.outcome, 'fail');
  assert.ok(unusableCtrlRt2.result.diffs.some((d) => d.path === 'ctrl-redeem-rotated.status'));

  const unusableRt2 = await runMockedScenario({ redeemStatus: 400 });
  assert.equal(unusableRt2.result.outcome, 'fail');
  assert.ok(unusableRt2.result.diffs.some((d) => d.path === 'redeem-rotated.status'));

  const replayAccepted = await runMockedScenario({ replayStatus: 200, replayBody: { access_token: 'leaked', refresh_token: 'leaked' } });
  assert.equal(replayAccepted.result.outcome, 'fail');
  assert.ok(replayAccepted.result.diffs.some((d) => d.path === 'replay-old.status'));
  assert.ok(replayAccepted.result.diffs.some((d) => d.path === 'replay-old.access_token'));
  assert.ok(replayAccepted.result.diffs.some((d) => d.path === 'replay-old.refresh_token'));

  const replayLeaksToken = await runMockedScenario({ replayStatus: 400, replayBody: { error: 'invalid_grant', access_token: 'secret-leak' } });
  assert.equal(replayLeaksToken.result.outcome, 'fail');
  assert.ok(replayLeaksToken.result.diffs.some((d) => d.path === 'replay-old.access_token'));
  assert.ok(!JSON.stringify(replayLeaksToken.result.diffs).includes('secret-leak'), 'leaked token must be redacted');

  const descendantLive = await runMockedScenario({ familyDeadStatus: 200, familyDeadBody: { access_token: 'at-4', refresh_token: 'rt-4' } });
  assert.equal(descendantLive.result.outcome, 'fail');
  assert.ok(descendantLive.result.diffs.some((d) => d.path === 'family-dead.status'));
});

test('$notEqualCapture and $nonemptyString unit edge cases fail closed and normalize rejects whitespace-only tokens', () => {
  assert.equal((normalizePayload({ access_token: 'abc' }) as Record<string, unknown>).access_token, NORMALIZED);
  assert.equal((normalizePayload({ access_token: '   ' }) as Record<string, unknown>).access_token, '   ');
  assert.equal((normalizePayload({ refresh_token: '\t\n' }) as Record<string, unknown>).refresh_token, '\t\n');

  const neExpect = parseExpectation({ status: 200, json: { access_token: { $nonemptyString: true } } }, 'expect');
  assert.deepEqual(compareResponse(neExpect, { status: 200, headers: {}, body: { access_token: 'ok' } }), []);
  for (const bad of ['', '  ', null, 42, true, {}, ['x'], undefined]) {
    const diffs = compareResponse(neExpect, { status: 200, headers: {}, body: { access_token: bad } });
    assert.ok(diffs.length > 0, `expected failure for ${JSON.stringify(bad)}`);
  }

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
  assert.equal(seed.seed_version, 1);
  const client = seed.clients.find((c) => c.client_id === 'client-public-refresh');
  assert.ok(client);
  assert.equal(client.public, true);
  assert.equal(client.token_endpoint_auth_method, 'none');
  assert.ok(!('client_secret' in client));
  assert.deepEqual(client.redirect_uris, ['https://client.example/callback']);
  assert.deepEqual(client.grant_types, ['authorization_code', 'refresh_token']);
  assert.deepEqual(client.scopes, ['openid', 'read']);
  const alice = seed.users.find((u) => u.username === 'alice');
  assert.ok(alice?.auto_approve_clients.includes('client-public-refresh'));
});

test('committed dual-SUT evidence reports pass with 16 steps, Rust build provenance, and current input digests', async () => {
  const evDir = path.join(repoRoot, 'docs', 'evidence', 'public-client-rotation-and-replay');
  const sourceMd = await readFile(path.join(evDir, 'SOURCE.md'), 'utf8');
  const provenance = await readFile(path.join(evDir, 'rust-build-provenance.txt'), 'utf8');
  const sutCfgRaw = await readFile(path.join(evDir, 'sut-config.yaml'), 'utf8');
  assert.deepEqual(await parseSutConfig(sutCfgRaw, evDir), { publicRefreshRotation: {} });

  for (const rel of [
    'examples/seed.yaml',
    'scenarios/token-lifecycle/refresh/public-client-rotation-and-replay.yaml',
    'docs/evidence/public-client-rotation-and-replay/sut-config.yaml',
    'schemas/scenario.schema.json',
    'runner/src/sut-runtime.ts',
    'runner/src/scenario.ts',
    'runner/src/runner.ts',
    'runner/src/matchers.ts',
    'runner/src/normalize.ts',
    'runner/src/compare.ts',
  ]) {
    const digest = createHash('sha256').update(await readFile(path.join(repoRoot, rel))).digest('hex');
    assert.ok(sourceMd.includes(digest), `SOURCE.md must pin current SHA-256 of ${rel}`);
  }

  assert.match(provenance, /^rust_commit: d63ffc64d50947c6db1eb40d4425ec67d7419f8f$/m);
  assert.match(provenance, /^rust_archive_sha256: d5cbf0754d312f56552fb20d15d4986288d5dd8be39d9c06b1d832d613cb6c72$/m);
  assert.match(provenance, /^build_exit_code: 0$/m);
  assert.match(provenance, /^binary_sha256: [0-9a-f]{64}$/m);
  assert.match(provenance, /^rust_workspace_inputs_sha256: [0-9a-f]{64}$/m);
  const binSha = /^binary_sha256: ([0-9a-f]{64})$/m.exec(provenance)?.[1];
  assert.ok(binSha && sourceMd.includes(binSha), 'SOURCE.md must include the built Rust binary SHA-256');
  assert.ok(sourceMd.includes('a794e7e179930075ae02d38cebadcb5e81293507'));
  assert.ok(sourceMd.includes('bb1f00ebc67f4356cc568a110cdde7c3dac2b49bd5828f77a6f1eb53baff25b4'));

  for (const file of ['rust-public-refresh-only.json', 'python-public-refresh-only.json']) {
    const report = JSON.parse(await readFile(path.join(evDir, file), 'utf8')) as {
      verdict: string; executed: number; passed: number; failed: number; deferred: number;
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
    assert.equal(report.results[0]?.steps, 16);
  }

  for (const [file, expectedPassed, expectedDeferred] of [
    ['rust-token-lifecycle.json', 38, 0],
    ['python-token-lifecycle.json', 37, 1],
  ] as const) {
    const report = JSON.parse(await readFile(path.join(evDir, file), 'utf8')) as {
      verdict: string; executed: number; passed: number; failed: number; deferred: number;
      results: Array<{ id: string; outcome: string; steps?: number }>;
    };
    assert.equal(report.verdict, 'pass', `${file} verdict`);
    assert.equal(report.executed, 38, `${file} executed`);
    assert.equal(report.passed, expectedPassed, `${file} passed`);
    assert.equal(report.failed, 0, `${file} failed`);
    assert.equal(report.deferred, expectedDeferred, `${file} deferred`);
    const entry = report.results.find((r) => r.id === SCENARIO_ID);
    assert.equal(entry?.outcome, 'pass', `${file} scenario outcome`);
    assert.equal(entry?.steps, 16, `${file} scenario steps`);
  }
});
