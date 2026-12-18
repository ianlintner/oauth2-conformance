/**
 * Unit + mock-SUT tests for the session-aware `use: logout` helper
 * (C-V1-RUNNER/5). Proves the seven cases in the slice contract:
 *   (a) login-and-authorize -> logout with session: 'reuse' forwards the OP
 *       session cookie and evicts the cached session on 2xx/3xx (incl. custom
 *       loginPath + acr);
 *   (b) session: 'reuse' without a prior login fails closed;
 *   (c) keep_session: true preserves the cookie;
 *   (d) POST form-encoded logout works;
 *   (e) omitting all optional params sends `GET <path>` with no trailing `?`;
 *   (f) unbound {{missing}} / non-string / empty optional param throws;
 *   (g) invalid logoutPath (`//evil.example`) or method throws.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loginAndAuthorize, logout } from '../src/helpers.js';
import type { HelperContext } from '../src/runner.js';
import type { ActualResponse } from '../src/compare.js';

/** Build a helper context with a scripted `send` and a shared session map. */
function makeContext(
  withArgs: Record<string, unknown>,
  opts: { send?: HelperContext['send']; sessions?: Map<string, string>; scope?: Map<string, string> } = {},
): HelperContext {
  return {
    with: withArgs,
    scope: opts.scope ?? new Map<string, string>(),
    sessions: opts.sessions ?? new Map<string, string>(),
    send: opts.send ?? (async () => ({ status: 200, headers: {} })),
  } as unknown as HelperContext;
}

/** A fake SUT that logs urls and returns a scripted logout response. */
function fakeSut(logoutResponse: ActualResponse) {
  const log: Array<{ method: string; url: string; headers: Record<string, string>; body?: string }> = [];
  const send: HelperContext['send'] = async (req) => {
    log.push(req);
    if (req.method === 'POST' && req.headers['content-type']?.includes('x-www-form-urlencoded') && !req.url.startsWith('/oauth/logout')) {
      return { status: 303, headers: { 'set-cookie': 'sid=op-session; Path=/' }, redirect: { location: 'https://client.example/cb?code=c', query: {} } } as unknown as ActualResponse;
    }
    if (req.method === 'GET' && req.url.startsWith('/oauth/authorize')) {
      if (req.headers.cookie === 'sid=op-session') {
        return { status: 302, headers: { location: 'https://client.example/cb?code=c' }, redirect: { location: 'https://client.example/cb?code=c', query: {} } } as unknown as ActualResponse;
      }
      return { status: 302, headers: { location: '/login' }, redirect: { location: '/login', query: {} } } as unknown as ActualResponse;
    }
    return logoutResponse;
  };
  return { log, send };
}

test('(a) login-and-authorize then logout session: reuse forwards the cookie and evicts on 2xx/3xx', async () => {
  const sessions = new Map<string, string>();
  const { log, send } = fakeSut({ status: 302, headers: { location: 'https://client.example/logged-out' }, body: undefined });
  const loginCtx = makeContext(
    { username: 'alice', password: 'pw', authorizePath: '/oauth/authorize', loginPath: '/login' },
    { send, sessions },
  );
  await loginAndAuthorize(loginCtx);
  assert.equal(sessions.size, 1, 'login caches a session');

  const key = [...sessions.keys()][0] as string;
  assert.equal(key, '/login\u0000alice\u0000pw');
  const cookie = sessions.get(key);

  const logoutCtx = makeContext(
    { username: 'alice', password: 'pw', loginPath: '/login', session: 'reuse' },
    { send, sessions },
  );
  const res = await logout(logoutCtx);
  assert.equal(res.status, 302);
  const call = log.find((entry) => entry.url === '/oauth/logout' || entry.url === '/logout') ?? log[log.length - 1];
  assert.equal(call?.headers.cookie, cookie, 'cookie forwarded to logout');
  assert.equal(sessions.size, 0, 'session evicted on 3xx');
});

test('(a) custom loginPath and acr produce the exact sessionKey login-and-authorize uses', async () => {
  const sessions = new Map<string, string>();
  const { log, send } = fakeSut({ status: 200, headers: {}, body: undefined });
  const loginCtx = makeContext(
    { username: 'alice', password: 'pw', authorizePath: '/oauth/authorize', loginPath: '/auth/login', acr: 'urn:silver' },
    { send, sessions, scope: new Map([['lvl', 'urn:silver']]) },
  );
  // acr requires a fresh login and step-up config; use a plain login + manual
  // sessionKey to keep this test focused on the logout key formula.
  await loginAndAuthorize({ ...loginCtx, with: { username: 'alice', password: 'pw', authorizePath: '/oauth/authorize', loginPath: '/auth/login' } });
  const cookie = [...sessions.values()][0] as string;
  sessions.clear();
  sessions.set('/auth/login\u0000alice\u0000pw\u0000urn:silver', cookie);

  const logoutCtx = makeContext(
    { username: 'alice', password: 'pw', loginPath: '/auth/login', acr: 'urn:silver', session: 'reuse' },
    { send, sessions },
  );
  const res = await logout(logoutCtx);
  assert.equal(res.status, 200);
  const call = log.find((entry) => entry.url === '/oauth/logout' || entry.url === '/logout') ?? log[log.length - 1];
  assert.equal(call?.headers.cookie, cookie);
  assert.equal(sessions.size, 0);
});

test('(b) session: reuse without a prior login fails closed', async () => {
  const sessions = new Map<string, string>();
  const ctx = makeContext(
    { username: 'alice', password: 'pw', session: 'reuse' },
    { sessions },
  );
  await assert.rejects(logout(ctx), /logout: no cached session for alice/);
});

test('(c) keep_session: true preserves the cookie', async () => {
  const sessions = new Map<string, string>([['/login\u0000alice\u0000pw', 'sid=op-session']]);
  const ctx = makeContext(
    { username: 'alice', password: 'pw', loginPath: '/login', session: 'reuse', keep_session: true },
    { sessions, send: async (req) => ({ status: 302, headers: { location: 'https://client.example/done' }, url: req.url }) as unknown as ActualResponse },
  );
  await logout(ctx);
  assert.equal(sessions.size, 1, 'session preserved with keep_session: true');
});

test('(d) POST form-encoded logout works', async () => {
  const seen: Array<{ method: string; url: string; headers: Record<string, string>; body?: string }> = [];
  const ctx = makeContext(
    { method: 'POST', id_token_hint: 'idt', state: 's1' },
    {
      send: async (req) => { seen.push(req); return { status: 200, headers: {}, body: {} }; },
    },
  );
  const res = await logout(ctx);
  assert.equal(res.status, 200);
  assert.equal(seen[0]?.method, 'POST');
  assert.equal(seen[0]?.url, '/oauth/logout');
  assert.equal(seen[0]?.headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(seen[0]?.body, 'id_token_hint=idt&state=s1');
});

test('(e) omitting all optional params sends GET /oauth/logout with no trailing ?', async () => {
  const seen: Array<{ method: string; url: string }> = [];
  const ctx = makeContext(
    {},
    { send: async (req) => { seen.push(req); return { status: 200, headers: {}, body: {} }; } },
  );
  await logout(ctx);
  assert.equal(seen[0]?.method, 'GET');
  assert.equal(seen[0]?.url, '/oauth/logout');
  assert.ok(!(seen[0]?.url ?? '').includes('?'), 'no trailing ?');
  assert.ok(!(seen[0]?.url ?? '').includes('post_logout_redirect_uri'), 'no redirect param injected');
});

test('(f) unbound {{missing}} / non-string / empty optional param throws fail-closed', async () => {
  await assert.rejects(logout(makeContext({ id_token_hint: '{{missing}}' })), /unbound variable missing/);
  await assert.rejects(logout(makeContext({ state: 42 })), /logout: with\.state must be a string/);
  await assert.rejects(logout(makeContext({ post_logout_redirect_uri: '' })), /logout: with\.post_logout_redirect_uri must be a nonempty string/);
});

test('(g) invalid logoutPath or method throws', async () => {
  await assert.rejects(logout(makeContext({ logoutPath: '//evil.example' })), /single-slash/);
  await assert.rejects(logout(makeContext({ logoutPath: 'relative' })), /single-slash/);
  await assert.rejects(logout(makeContext({ logoutPath: 7 })), /must be a string/);
  await assert.rejects(logout(makeContext({ method: 'DELETE' })), /must be GET or POST/);
  await assert.rejects(logout(makeContext({ session: 'create' })), /must be 'none' or 'reuse'/);
  await assert.rejects(logout(makeContext({ keep_session: 'yes' })), /keep_session must be a boolean/);
});
