/**
 * Regression tests for the logout scenarios. The six `use: logout` scenarios
 * stay `draft` until the Rust/Python ports accept the logout seed live; each
 * must still pass the session-aware fake SUT so matchers/captures are correct.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHmac } from 'node:crypto';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { runScenarios, type ScenarioHelper } from '../src/runner.js';
import { parseScenario } from '../src/scenario.js';
import { loginAndAuthorize, logout } from '../src/helpers.js';
import { forgeJwt } from '../src/forge-jwt.js';
import { readLogoutToken, frontchannelCapture } from '../src/logout-helpers.js';
import { startLogoutReceiver } from '../src/logout-receiver.js';

const repository = path.resolve(import.meta.dirname, '../..');

// Real HMAC-signed JWTs so the fake SUT can verify a JWS signature (and detect
// a tampered hint) instead of keying on a payload field.
const signingSecret = 'fake-sut-hs256-secret';
const b64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
const sign = (header: string, body: string) => createHmac('sha256', signingSecret).update(`${header}.${body}`).digest('base64url');

function jwt(payload: Record<string, unknown>): string {
  const header = b64url({ alg: 'HS256', typ: 'logout+jwt' });
  const body = b64url(payload);
  return `${header}.${body}.${sign(header, body)}`;
}

/** Verify a compact JWS against the fake SUT's HMAC key. */
function verifyJws(token: string): boolean {
  const [header = '', body = '', signature = ''] = token.split('.');
  return header !== '' && body !== '' && signature !== '' && signature === sign(header, body);
}

const idToken = jwt({ iss: 'http://localhost:8080', sub: 'alice', aud: 'client-logout' });
const logoutToken = jwt({
  iss: 'http://localhost:8080', aud: 'client-logout', iat: 1795430000,
  jti: 'logout-jti-1', sid: 'sid-1',
  events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
});

async function loadScenario(name: string) {
  const text = await readFile(path.join(repository, 'scenarios/oidc-basic/logout', name), 'utf8');
  return parseScenario(parseYaml(text));
}

function logoutHelpers(): Record<string, ScenarioHelper> {
  return {
    'login-and-authorize': loginAndAuthorize,
    'logout': logout,
    'forge-jwt': forgeJwt,
    'read-logout-token': readLogoutToken,
    'frontchannel-capture': frontchannelCapture,
  };
}

// Session-aware fake SUT. `verifyHintSignature: false` models a SUT that
// ignores the JWS signature and accepts any `sub: alice` hint, so the
// signature-validated scenario fails against it.
function sessionAwareFetch(receiver: Awaited<ReturnType<typeof startLogoutReceiver>>, opts: { verifyHintSignature?: boolean } = {}) {
  const verifyHintSignature = opts.verifyHintSignature !== false;
  let activeSession: string | null = null;
  const hintRejected = (hint: string) => (verifyHintSignature ? !verifyJws(hint)
    : (JSON.parse(Buffer.from(hint.split('.')[1] ?? '', 'base64url').toString('utf8')) as { sub?: unknown }).sub !== 'alice');
  return async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const cookie = new Headers(init?.headers).get('cookie');
    const authed = activeSession !== null && cookie === activeSession;
    if (url.pathname === '/.well-known/openid-configuration') {
      return Response.json({ end_session_endpoint: 'http://localhost:8080/oauth/logout', backchannel_logout_supported: true, frontchannel_logout_supported: true });
    }
    if (url.pathname === '/auth/login' && init?.method === 'POST') {
      activeSession = 'op_session=alice';
      return new Response(null, { status: 302, headers: new Headers({ location: '/oauth/authorize', 'set-cookie': `${activeSession}; Path=/` }) });
    }
    if (url.pathname === '/oauth/authorize') {
      if (!authed) return new Response(null, { status: 302, headers: { location: '/auth/login' } });
      const state = url.searchParams.get('state') ?? '';
      return new Response(null, { status: 302, headers: { location: `https://client.example/callback?code=code-1&state=${state}` } });
    }
    if (url.pathname === '/oauth/token') return Response.json({ access_token: 'at-1', id_token: idToken });
    if (url.pathname === '/oauth/logout') {
      const requested = url.searchParams.get('post_logout_redirect_uri');
      const hint = url.searchParams.get('id_token_hint');
      if (hint !== null && hintRejected(hint)) return Response.json({ error: 'invalid_request' }, { status: 400 });
      if (requested === 'https://client.example/logged-out/extra') return Response.json({ error: 'invalid_request' }, { status: 400 });
      if (requested !== null) {
        const location = new URL(requested);
        location.searchParams.set('state', url.searchParams.get('state') ?? '');
        if (activeSession === cookie) activeSession = null;
        return new Response(null, { status: 302, headers: { location: location.toString() } });
      }
      // Back-channel logout: POST logout_token to the receiver, then an iframe.
      const target = new URL(receiver.url);
      await fetch(target, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ logout_token: logoutToken }).toString() });
      if (activeSession === cookie) activeSession = null;
      return new Response('<iframe src="http://127.0.0.1:8099/frontchannel-logout?iss=op&amp;sid=sid-1"></iframe>', { status: 200, headers: { 'content-type': 'text/html' } });
    }
    if (url.hostname === '127.0.0.1') return fetch(input, init);
    return new Response('not found', { status: 404 });
  };
}

const logoutNames = [
  'post-logout-redirect-state-echo.yaml',
  'post-logout-redirect-unregistered-rejected.yaml',
  'backchannel-logout-token-claims.yaml',
  'frontchannel-logout-iframes.yaml',
  'id-token-hint-signature-validated.yaml',
  'backchannel-only-logged-in-clients.yaml',
];

test('each of the six `use: logout` scenarios can pass against a compliant session-aware fake SUT', async () => {
  const receiver = await startLogoutReceiver({ host: '127.0.0.1', port: 0, path: '/backchannel-logout' });
  try {
    for (const name of logoutNames) {
      const scenario = await loadScenario(name);
      // Every scenario must reach logout through the logout helper with a
      // reused OP session, never an unauthenticated raw GET /oauth/logout.
      const logoutStep = scenario.steps.find((s) => (s as { use?: string }).use === 'logout');
      assert.ok(logoutStep, `${name} must use the 'logout' helper`);
      assert.equal((logoutStep as { with?: { session?: string } }).with?.session, 'reuse', `${name} must reuse the OP session`);
      const report = await runScenarios([scenario], {
        baseUrl: 'http://localhost:8080', implementation: 'fake', contract: '0.1.0',
        fetchImpl: sessionAwareFetch(receiver) as typeof fetch,
        helpers: logoutHelpers(),
        sut: { logoutReceiverInstance: receiver },
      });
      assert.deepEqual(report.results[0]?.diffs ?? [], [], `${name}: ${JSON.stringify(report.results[0]?.diffs)}`);
    }
  } finally {
    await receiver.close();
  }
});

test('id-token-hint-signature-validated fails against a SUT that ignores the signature but accepts sub: alice', async () => {
  const receiver = await startLogoutReceiver({ host: '127.0.0.1', port: 0, path: '/backchannel-logout' });
  try {
    // Distinguishing negative: a signature-ignoring SUT redirects, so the
    // non-redirect-pinning scenario must diff (it measures signature validation).
    const scenario = await loadScenario('id-token-hint-signature-validated.yaml');
    const report = await runScenarios([scenario], {
      baseUrl: 'http://localhost:8080', implementation: 'fake', contract: '0.1.0',
      fetchImpl: sessionAwareFetch(receiver, { verifyHintSignature: false }) as typeof fetch,
      helpers: logoutHelpers(),
      sut: {},
    });
    assert.ok((report.results[0]?.diffs.length ?? 0) > 0, 'signature-ignoring SUT must fail the scenario, got: ' + JSON.stringify(report.results[0]?.diffs));
  } finally {
    await receiver.close();
  }
});

test('backchannel-only-logged-in-clients marks a baseline, asserts the idle path stays silent, and expects zero unexpected requests', async () => {
  const scenario = await loadScenario('backchannel-only-logged-in-clients.yaml');
  const steps = scenario.steps as Array<{ use?: string; with?: Record<string, unknown>; expect?: unknown }>;
  const mark = steps.find((s) => s.use === 'read-logout-token' && s.with?.markOnly === true);
  assert.ok(mark, 'must have a markOnly read-logout-token step to establish the scenario baseline');
  const receive = steps.find((s) => s.use === 'read-logout-token' && s.with?.markOnly !== true);
  assert.ok(receive, 'must have an asserting read-logout-token step');
  const withArgs = receive!.with ?? {};
  assert.equal(withArgs.assertNoRequestOnPath, '/backchannel-logout-idle');
  assert.equal(withArgs.baselineCursor, '{{baseline}}', 'the assertion must scope to the marked baseline cursor');
  const expectText = JSON.stringify(receive!.expect);
  assert.match(expectText, /unexpected_path_count/);
  assert.match(expectText, /"unexpected_path_count":0/);
});

test('id-token-hint-aud remains an unfinished draft and fails closed rather than passing vacuously', async () => {
  const scenario = await loadScenario('id-token-hint-aud.yaml');
  assert.equal(scenario.status, 'draft');
  assert.ok(!scenario.steps.some((s) => (s as { use?: string }).use === 'logout'), 'foreign-aud draft keeps the raw GET, no session');
  const report = await runScenarios([scenario], {
    baseUrl: 'http://localhost:8080', implementation: 'fake', contract: '0.1.0',
    fetchImpl: (async () => Response.json({ error: 'invalid_request' }, { status: 400 })) as typeof fetch,
    helpers: {}, sut: {},
  });
  assert.ok((report.results[0]?.diffs.length ?? 0) > 0, 'unfinished foreign-aud draft must not pass');
});

test('non-overlay logout scenarios prove the OP ends the session server-side', async () => {
  let activeSession: string | null = null;
  const discovery = {
    end_session_endpoint: 'http://localhost:8080/oauth/logout',
    backchannel_logout_supported: true,
    frontchannel_logout_supported: true,
  };
  const fakeFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const cookie = new Headers(init?.headers).get('cookie');
    const authed = activeSession !== null && cookie === activeSession;
    if (url.pathname === '/.well-known/openid-configuration') {
      return Response.json(discovery);
    }
    if (url.pathname === '/auth/login' && init?.method === 'POST') {
      activeSession = 'op_session=alice';
      return new Response(null, { status: 302, headers: new Headers({ location: '/oauth/authorize', 'set-cookie': `${activeSession}; Path=/` }) });
    }
    if (url.pathname === '/oauth/authorize') {
      if (!authed) {
        const promptNone = url.searchParams.get('prompt') === 'none';
        const state = url.searchParams.get('state') ?? '';
        const location = promptNone
          ? `https://client.example/callback?error=login_required&state=${state}`
          : '/auth/login';
        return new Response(null, { status: 302, headers: { location } });
      }
      const state = url.searchParams.get('state') ?? '';
      return new Response(null, { status: 302, headers: { location: `https://client.example/callback?code=code-1&state=${state}` } });
    }
    if (url.pathname === '/oauth/token') {
      return Response.json({ access_token: 'at-1', id_token: idToken });
    }
    if (url.pathname === '/oauth/logout') {
      if (activeSession === cookie) activeSession = null;
      return new Response('logged out', { status: 200 });
    }
    return new Response('not found', { status: 404 });
  };
  const run = (scenarioName: string, fetchImpl: typeof fakeFetch, helpers: Record<string, ScenarioHelper>) =>
    loadScenario(scenarioName).then((scenario) => runScenarios([scenario], {
      baseUrl: 'http://localhost:8080', implementation: 'fake', contract: '0.1.0',
      fetchImpl, helpers, sut: {},
    }));
  const sessionHelpers = { 'login-and-authorize': loginAndAuthorize, 'logout': logout };
  const endsSession = await run('session-ended.yaml', fakeFetch as typeof fetch, sessionHelpers);
  assert.deepEqual(endsSession.results[0]?.diffs ?? [], [], `session-ended: ${JSON.stringify(endsSession.results[0]?.diffs)}`);
  const discoveryOnly: typeof fakeFetch = async (input) =>
    String(input).includes('/.well-known/openid-configuration')
      ? Response.json(discovery)
      : new Response('not found', { status: 404 });
  for (const name of ['metadata-end-session.yaml', 'metadata-backchannel.yaml', 'metadata-frontchannel.yaml']) {
    const report = await run(name, discoveryOnly, {});
    assert.deepEqual(report.results[0]?.diffs ?? [], [], `${name}: ${JSON.stringify(report.results[0]?.diffs)}`);
  }
});
