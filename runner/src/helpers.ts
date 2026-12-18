/**
 * Runner step helpers.
 *
 * `login-and-authorize` drives the interactive authorization-code flow a
 * black-box SUT exposes: the runner posts credentials to the SUT's test-mode
 * login form, follows the resulting authorization redirect, and returns the
 * redirect response so the scenario can assert on the `code` it carries.
 *
 * The helper is deliberately thin: it performs HTTP the SUT already offers and
 * never assumes a particular framework, session cookie name or HTML shape
 * beyond a form that accepts `username` and `password`.
 */

import { headerValue } from './compare.js';
import type { HelperContext } from './runner.js';
import { interpolate } from './scenario.js';
import { StepFailure } from './step-failure.js';

function requireString(value: unknown, name: string): string {
  if (typeof value !== 'string' || value === '') throw new Error(`login-and-authorize: with.${name} must be a nonempty string`);
  return value;
}

/**
 * Run-wide login-session key shared by `login-and-authorize` and `logout`.
 * Both helpers MUST feed byte-identical `loginPath` / `username` / `password` /
 * `acr` values here (same interpolation, same defaults) so a session cached by
 * one helper is found by the other.
 */
function buildSessionKey(loginPath: string, username: string, password: string, acr?: string): string {
  return `${loginPath}\u0000${username}\u0000${password}${acr !== undefined ? `\u0000${acr}` : ''}`;
}

/**
 * Reject a path that is not a single-slash same-origin relative path. A query
 * (`?`), fragment (`#`) or backslash (`\\`) is rejected too: a fragment is never
 * sent by HTTP clients (so any appended params would be silently dropped), and a
 * pre-baked query on `logoutPath` silently truncates GET-vs-POST params and moves
 * them off the request URL for POST.
 */
function requireLocalPath(value: string, label: string): string {
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\') || value.includes('?') || value.includes('#')) {
    throw new Error(`${label} must be a single-slash same-origin relative path without a query or fragment`);
  }
  return value;
}

/**
 * Resolve `{{name}}` placeholders against `scope`: each complete placeholder
 * becomes its bound value, or an empty string when unbound. A malformed
 * placeholder is copied through verbatim.
 *
 * This is a linear scan, deliberately not a regex: `/\{\{([^}]+)\}\}/g`
 * backtracks quadratically on brace-heavy input (CodeQL js/polynomial-redos).
 */
export function resolveTemplate(value: string, scope: ReadonlyMap<string, string>): string {
  let out = '';
  let i = 0;
  while (i < value.length) {
    const open = value.indexOf('{{', i);
    if (open < 0) {
      out += value.slice(i);
      break;
    }
    out += value.slice(i, open);
    const close = value.indexOf('}}', open + 2);
    if (close < 0) {
      out += value.slice(open);
      break;
    }
    // A valid name has no `}` (the old regex used `[^}]+`), so the first `}`
    // after `{{` must be the start of the `}}` pair. Otherwise copy one char
    // and rescan, mirroring the regex engine retrying at the next position.
    if (value.indexOf('}', open + 2) !== close) {
      out += value.charAt(open);
      i = open + 1;
      continue;
    }
    const name = value.slice(open + 2, close);
    out += name === '' ? value.slice(open, close + 2) : (scope.get(name) ?? '');
    i = close + 2;
  }
  return out;
}

function cookieFrom(response: { headers: Record<string, string> }, previous?: string): string | undefined {
  const setCookie = headerValue(response.headers, 'set-cookie');
  if (setCookie !== undefined) return setCookie.split(';')[0];
  return previous;
}

/**
 * True when `location` is the SUT's own login step: a same-origin relative
 * target (path starts with `/`, not `//`) whose pathname equals the contract
 * login path (or the common `/login`, `/auth/login`). Absolute redirects go to
 * the client and are the final authorization response.
 */
function isLoginRedirect(location: string, loginPath: string): boolean {
  if (!location.startsWith('/') || location.startsWith('//')) return false;
  const pathname = location.split(/[?#]/, 1)[0] ?? '';
  return pathname === loginPath || pathname.endsWith('/login');
}

export async function loginAndAuthorize(context: HelperContext): Promise<import('./compare.js').ActualResponse> {
  const username = requireString(context.with.username, 'username');
  const password = requireString(context.with.password, 'password');
  const authorizePath = requireString(context.with.authorizePath, 'authorizePath');

  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(context.with.query ?? {})) {
    query.append(key, resolveTemplate(String(value), context.scope));
  }
  const authorizeUrl = query.size > 0 ? `${authorizePath}?${query.toString()}` : authorizePath;

  const loginPath = interpolate(typeof context.with.loginPath === 'string' ? context.with.loginPath : '/login', context.scope);
  const sessionMode = typeof context.with.session === 'string' ? context.with.session : undefined;

  // Optional step-up ACR choice (contract section 7.12). Fail closed when the
  // capability is not configured, so a draft defers instead of passing vacuously.
  let acr: string | undefined;
  if (context.with.acr !== undefined) {
    if (typeof context.with.acr !== 'string' || context.with.acr === '') {
      throw new Error('login-and-authorize: with.acr must be a nonempty string');
    }
    if (context.sut?.stepUpAcrLogin === undefined) {
      throw new Error('login-and-authorize: step-up-acr-login is not configured (set sutConfig.stepUpAcrLogin)');
    }
    if (sessionMode === 'none' || sessionMode === 'reuse') {
      throw new Error(`login-and-authorize: with.acr requires a fresh login; session=${sessionMode} skips the login POST (use session: create or omit session)`);
    }
    acr = interpolate(context.with.acr, context.scope);
    if (acr === '') throw new Error('login-and-authorize: with.acr resolved to an empty string');
  }
  const sessionKey = buildSessionKey(loginPath, username, password, acr);

  // `session: none` — send no cookie and don't save a session (fresh browser).
  if (sessionMode === 'none') {
    return context.send({ method: 'GET', url: authorizeUrl, headers: {} });
  }

  // `session: reuse` — must have a saved session; skip the login form entirely.
  if (sessionMode === 'reuse') {
    const cachedCookie = context.sessions?.get(sessionKey);
    if (cachedCookie === undefined) {
      throw new Error('login-and-authorize: session=reuse but no saved session (did a session=create step run first?)');
    }
    return context.send({ method: 'GET', url: authorizeUrl, headers: { cookie: cachedCookie } });
  }

  // `session: create` — always post credentials fresh, bypassing the cache.
  if (sessionMode === 'create') {
    // Delete any cached session first so we force a fresh login.
    context.sessions?.delete(sessionKey);
  }

  // Default (no explicit session mode, or `session: create`): reuse cached
  // sessions, but fall through to a fresh login when the session is stale
  // or absent.
  if (sessionMode === undefined) {
    const cachedCookie = context.sessions?.get(sessionKey);
    if (cachedCookie !== undefined) {
      const reused = await context.send({ method: 'GET', url: authorizeUrl, headers: { cookie: cachedCookie } });
      const reusedLocation = reused.redirect?.location;
      const needsLogin = reused.status >= 300 && reused.status < 400 && reusedLocation !== undefined && isLoginRedirect(reusedLocation, loginPath);
      if (!needsLogin) return reused;
      context.sessions?.delete(sessionKey);
    }
  }

  const authorize = await context.send({
    method: 'GET',
    url: authorizeUrl,
    headers: {},
  });

  // A SUT that needs no interactive login (granted consent) redirects straight
  // back to the client; report that response. A redirect to the SUT's own
  // login step (a same-origin relative target at loginPath) is NOT the final
  // authorization response: continue by submitting credentials.
  if (authorize.status >= 300 && authorize.status < 400 && authorize.redirect !== undefined && !isLoginRedirect(authorize.redirect.location, loginPath)) {
    return authorize;
  }

  const cookie = cookieFrom(authorize);
  const loginForm = new URLSearchParams({ username, password });
  if (acr !== undefined && context.sut?.stepUpAcrLogin !== undefined) loginForm.set(context.sut.stepUpAcrLogin.acrField, acr);
  const body = loginForm.toString();
  const login = await context.send({
    method: 'POST',
    url: loginPath,
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      ...(cookie !== undefined ? { cookie } : {}),
    },
    body,
  });
  if (login.status >= 400) {
    throw new Error(`login-and-authorize: SUT login failed with status ${login.status}`);
  }
  // A refused login (bad credentials, throttling) is redirected back to the
  // login form with `error=`; surfacing it here keeps a code-less redirect
  // from being mistaken for an authorization result.
  const loginLocation = login.redirect?.location;
  if (loginLocation !== undefined && isLoginRedirect(loginLocation, loginPath) && /[?&]error=/.test(loginLocation)) {
    if (/[?&]error=too_many_attempts(?:[&#]|$)/.test(loginLocation)) throw new StepFailure('throttled');
    throw new Error('login-and-authorize: SUT login refused');
  }

  const loginCookie = cookieFrom(login, cookie);
  if (loginCookie !== undefined) context.sessions?.set(sessionKey, loginCookie);
  // Reference SUTs save a post-login replay URL (e.g. after stripping the
  // one-shot `max_age`/prompt=login params). Follow the SUT's redirect rather
  // than replaying the original authorize URL, which would re-trigger the
  // very re-authentication the SUT just completed. Fall back to the original
  // URL when the login response has no usable same-origin redirect.
  const replayLocation = loginLocation;
  const originalPath = authorizeUrl.split('?', 1)[0] ?? '';
  const replayPath = replayLocation?.split('?', 1)[0] ?? '';
  const followSutRedirect = replayLocation !== undefined
    && replayLocation.startsWith('/')
    && !replayLocation.startsWith('//')
    && replayPath === originalPath;
  const replayUrl = followSutRedirect ? replayLocation : authorizeUrl;
  return context.send({
    method: 'GET',
    url: replayUrl,
    headers: {
      ...(loginCookie !== undefined ? { cookie: loginCookie } : {}),
    },
  });
}

/**
 * RP-initiated logout helper (OIDC RP-Initiated Logout 1.0; contract §7.8).
 *
 * `with.logoutPath` (default `/oauth/logout`) is the same-origin relative path,
 * validated as a single-slash path. `with.method` is `GET` (default) or `POST`.
 * `with.session: 'reuse'` forwards the OP session cookie cached by
 * `login-and-authorize` (the same `sessionKey` formula) and evicts the cache on
 * a `2xx`/`3xx` logout response unless `with.keep_session: true`.
 *
 * Optional params (`id_token_hint`, `post_logout_redirect_uri`, `state`,
 * `client_id`) are sent only when present and nonempty after interpolation;
 * never a hardcoded redirect. All string inputs fail closed via `interpolate`.
 */
export async function logout(context: HelperContext): Promise<import('./compare.js').ActualResponse> {
  const logoutPathRaw = context.with.logoutPath === undefined ? '/oauth/logout' : context.with.logoutPath;
  if (typeof logoutPathRaw !== 'string') throw new Error('logout: with.logoutPath must be a string');
  const path = requireLocalPath(interpolate(logoutPathRaw, context.scope), 'logout: with.logoutPath');

  const method = context.with.method === undefined ? 'GET' : context.with.method;
  if (method !== 'GET' && method !== 'POST') throw new Error('logout: with.method must be GET or POST');

  const keepSession = context.with.keep_session === undefined ? false : context.with.keep_session;
  if (typeof keepSession !== 'boolean') throw new Error('logout: with.keep_session must be a boolean');

  const params = new URLSearchParams();
  for (const key of ['id_token_hint', 'post_logout_redirect_uri', 'state', 'client_id']) {
    if (context.with[key] === undefined) continue;
    if (typeof context.with[key] !== 'string') throw new Error(`logout: with.${key} must be a string`);
    const resolved = interpolate(context.with[key] as string, context.scope);
    if (resolved === '') throw new Error(`logout: with.${key} must be a nonempty string`);
    params.set(key, resolved);
  }

  let headers: Record<string, string> = {};
  let sessionKey: string | undefined;
  const sessionMode = context.with.session === undefined ? 'none' : context.with.session;
  if (sessionMode !== 'none' && sessionMode !== 'reuse') throw new Error("logout: with.session must be 'none' or 'reuse'");

  if (sessionMode === 'reuse') {
    const username = requireString(context.with.username, 'username');
    const password = requireString(context.with.password, 'password');
    const loginPathRaw = context.with.loginPath === undefined ? '/login' : context.with.loginPath;
    if (typeof loginPathRaw !== 'string') throw new Error('logout: with.loginPath must be a string');
    const loginPath = requireLocalPath(interpolate(loginPathRaw, context.scope), 'logout: with.loginPath');
    let acr: string | undefined;
    if (context.with.acr !== undefined) {
      if (typeof context.with.acr !== 'string') throw new Error('logout: with.acr must be a nonempty string');
      acr = interpolate(context.with.acr, context.scope);
      if (acr === '') throw new Error('logout: with.acr resolved to an empty string');
    }
    sessionKey = buildSessionKey(loginPath, username, password, acr);
    const cachedCookie = context.sessions?.get(sessionKey);
    if (cachedCookie === undefined) throw new Error(`logout: no cached session for ${username}`);
    headers = { cookie: cachedCookie };
  }

  // `logoutPath` never carries a query (requireLocalPath rejects `?`), so GET
  // appends optional params as the query string and POST puts them in the
  // form body — the two branches agree on `path` exactly.
  const url = params.size === 0 ? path : `${path}?${params.toString()}`;
  const response = await context.send(method === 'POST'
    ? { method, url: path, headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded' }, body: params.toString() }
    : { method, url, headers });

  if (sessionKey !== undefined && !keepSession && response.status >= 200 && response.status < 400) {
    context.sessions?.delete(sessionKey);
  }
  return response;
}

/**
 * RFC 8628 verification-page driver (`use: device-verify`).
 *
 * Logs the seeded user in through the SUT's test login form, then submits
 * `with.user_code` (may use `{{var}}`) to `with.verifyPath` (default
 * `/oauth/device/verify`) with `action=approve|deny` (`with.action`, default
 * approve). Returns the verification response.
 */
export async function deviceVerify(context: HelperContext): Promise<import('./compare.js').ActualResponse> {
  const username = requireString(context.with.username, 'username');
  const password = requireString(context.with.password, 'password');
  const userCode = resolveTemplate(requireString(context.with.user_code, 'user_code'), context.scope);
  if (userCode === '') throw new Error('device-verify: user_code resolved to an empty value');
  const action = typeof context.with.action === 'string' ? context.with.action : 'approve';
  if (action !== 'approve' && action !== 'deny') throw new Error('device-verify: with.action must be approve or deny');
  const loginPath = typeof context.with.loginPath === 'string' ? context.with.loginPath : '/login';
  const verifyPath = typeof context.with.verifyPath === 'string' ? context.with.verifyPath : '/oauth/device/verify';

  const login = await context.send({
    method: 'POST',
    url: loginPath,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ username, password }).toString(),
  });
  if (login.status >= 400) throw new Error(`device-verify: SUT login failed with status ${login.status}`);
  const cookie = cookieFrom(login);
  const cookieHeader: Record<string, string> = cookie !== undefined ? { cookie } : {};

  // Load the verification page first and echo whatever hidden fields it emits.
  const page = await context.send({
    method: 'GET',
    url: `${verifyPath}?${new URLSearchParams({ user_code: userCode }).toString()}`,
    headers: cookieHeader,
  });
  if (page.status >= 400) throw new Error(`device-verify: verification page returned status ${page.status}`);

  const form = new URLSearchParams();
  for (const [name, value] of hiddenInputs(page.text ?? '')) form.append(name, value);
  // The scenario's code and action always win over page-provided values; with
  // no hidden inputs this leaves exactly `user_code` + `action`.
  form.set('user_code', userCode);
  form.set('action', action);

  return context.send({
    method: 'POST',
    url: verifyPath,
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...cookieHeader },
    body: form.toString(),
  });
}

const HTML_ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

function unescapeHtml(value: string): string {
  return value.replace(/&(?:#(\d+)|#[xX]([0-9a-fA-F]+)|([a-zA-Z]+));/g, (match, dec?: string, hex?: string, named?: string) => {
    if (dec !== undefined) return String.fromCodePoint(Number(dec));
    if (hex !== undefined) return String.fromCodePoint(parseInt(hex, 16));
    return (named !== undefined ? HTML_ENTITIES[named] : undefined) ?? match;
  });
}

/** Extract `<input type="hidden" name=".." value="..">` pairs, in document order. */
function hiddenInputs(html: string): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  for (const tag of html.match(/<input\b[^>]*>/gi) ?? []) {
    const attrs = new Map<string, string>();
    for (const m of tag.matchAll(/([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g)) {
      attrs.set(m[1]!.toLowerCase(), m[2] ?? m[3] ?? m[4] ?? '');
    }
    const name = attrs.get('name');
    if (attrs.get('type')?.toLowerCase() === 'hidden' && name !== undefined && name !== '') {
      pairs.push([unescapeHtml(name), unescapeHtml(attrs.get('value') ?? '')]);
    }
  }
  return pairs;
}
