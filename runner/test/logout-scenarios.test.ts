/**
 * Regression tests for the logout scenarios.
 *
 * The six `use: logout` scenarios (four rewritten + two new) stay `draft`
 * until the Rust/Python reference ports accept the logout seed and validate
 * the id_token_hint / logged-in-RP filtering live. Each must pass against a
 * fully compliant session-aware fake SUT so the matchers, captures and session
 * cookie forwarding are correct; a later promotion must not hide a defect as a
 * port deviation. The runner and receiver are real; only the SUT HTTP responses
 * are faked with an injected fetch implementation.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { runScenarios, type ScenarioHelper } from '../src/runner.js';
import { parseScenario } from '../src/scenario.js';
import { loginAndAuthorize, logout } from '../src/helpers.js';
import { forgeJwt } from '../src/forge-jwt.js';
import { readLogoutToken, frontchannelCapture } from '../src/logout-helpers.js';
import { startLogoutReceiver } from '../src/logout-receiver.js';

const repository = path.resolve(import.meta.dirname, '../..');

function jwt(payload: Record<string, unknown>): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'logout+jwt' })}.${encode(payload)}.signature`;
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

// Session-aware fake SUT: GET /oauth/authorize redirects unauthenticated
// clients to /auth/login; POST /auth/login sets the OP session cookie; a
// following GET /oauth/authorize with that cookie redirects to the callback
// with a code. /oauth/logout honors the cached cookie via `session: reuse`.
function sessionAwareFetch(receiver: Awaited<ReturnType<typeof startLogoutReceiver>>) {
  let activeSession: string | null = null;
  return async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const cookie = new Headers(init?.headers).get('cookie');
    const authed = activeSession !== null && cookie === activeSession;
    if (url.pathname === '/.well-known/openid-configuration') {
      return Response.json({
        end_session_endpoint: 'http://localhost:8080/oauth/logout',
        backchannel_logout_supported: true,
        frontchannel_logout_supported: true,
      });
    }
    if (url.pathname === '/auth/login' && init?.method === 'POST') {
      activeSession = 'op_session=alice';
      return new Response(null, { status: 302, headers: new Headers({ location: '/oauth/authorize', 'set-cookie': `${activeSession}; Path=/` }) });
    }
    if (url.pathname === '/oauth/authorize') {
      if (!authed) {
        return new Response(null, { status: 302, headers: { location: '/auth/login' } });
      }
      const state = url.searchParams.get('state') ?? '';
      return new Response(null, { status: 302, headers: { location: `https://client.example/callback?code=code-1&state=${state}` } });
    }
    if (url.pathname === '/oauth/token') {
      return Response.json({ access_token: 'at-1', id_token: idToken });
    }
    if (url.pathname === '/oauth/logout') {
      const requested = url.searchParams.get('post_logout_redirect_uri');
      // Model RP-Initiated Logout §2: a hint whose payload was tampered (the
      // forge-jwt `claims` step sets sub: eve) must be rejected, not acted on.
      const hint = url.searchParams.get('id_token_hint');
      if (hint !== null) {
        const payload = JSON.parse(Buffer.from(hint.split('.')[1] ?? '', 'base64url').toString('utf8'));
        if (payload.sub !== 'alice') {
          return Response.json({ error: 'invalid_request' }, { status: 400 });
        }
      }
      if (requested === 'https://client.example/logged-out/extra') {
        return Response.json({ error: 'invalid_request' }, { status: 400 });
      }
      if (requested !== null) {
        const location = new URL(requested);
        location.searchParams.set('state', url.searchParams.get('state') ?? '');
        if (activeSession === cookie) activeSession = null;
        return new Response(null, { status: 302, headers: { location: location.toString() } });
      }
      // Back-channel logout: POST the logout_token to the receiver, then render
      // a front-channel iframe. No POST is sent to the idle client's URI.
      const target = new URL(receiver.url);
      await fetch(target, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ logout_token: logoutToken }).toString() });
      if (activeSession === cookie) activeSession = null;
      return new Response('<iframe src="http://127.0.0.1:8099/frontchannel-logout?iss=op&amp;sid=sid-1"></iframe>', {
        status: 200, headers: { 'content-type': 'text/html' },
      });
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

test('backchannel-only-logged-in-clients asserts the idle path stays silent and expects zero unexpected requests', async () => {
  const scenario = await loadScenario('backchannel-only-logged-in-clients.yaml');
  const receive = scenario.steps.find((s) => (s as { use?: string }).use === 'read-logout-token');
  assert.ok(receive, 'must have a read-logout-token step');
  const withArgs = (receive as { with?: Record<string, unknown> }).with ?? {};
  assert.equal(withArgs.assertNoRequestOnPath, '/backchannel-logout-idle');
  const expectText = JSON.stringify((receive as { expect?: unknown }).expect);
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
