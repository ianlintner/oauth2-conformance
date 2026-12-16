/**
 * Regression tests for the two C-PQ Ticket 5 `scenarios/pqc/default` drafts:
 * the checked-in YAML files are loaded and executed by the real runner against
 * a compliant fake SUT, so a broken step/matcher/capture in either fixture
 * fails this suite instead of being deferred silently as a port deviation.
 * No SUT implementation is involved; only HTTP responses are faked.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
import { parse as parseYaml } from 'yaml';
import { runScenarios, type RunReport } from '../src/runner.js';
import { parseScenario, type Scenario } from '../src/scenario.js';
import { loginAndAuthorize } from '../src/helpers.js';
import { checkAlgJwks } from '../src/alg-agility.js';
import { verifyJws } from '../src/verify-jws.js';
import type { SutRuntime } from '../src/sut-runtime.js';

const repository = path.resolve(import.meta.dirname, '../..');
const defaultDir = path.join(repository, 'scenarios/pqc/default');
const baseUrl = 'http://localhost:8080';
const b64 = (value: Buffer | string): string => Buffer.from(value).toString('base64url');

async function load(name: string): Promise<Scenario> {
  return parseScenario(parseYaml(await readFile(path.join(defaultDir, name), 'utf8')));
}

function assertClean(result: { outcome: string; diffs: unknown[] }, label: string): void {
  assert.deepEqual(result.diffs, [], `${label}: ${JSON.stringify(result.diffs)}`);
  assert.equal(result.outcome, 'pass', label);
}

test('both checked-in pqc/default drafts are wired to their contract assertions', async () => {
  const names = (await readdir(defaultDir)).filter((name) => name.endsWith('.yaml')).sort();
  assert.deepEqual(names, ['encoded-token-budget.yaml', 'pq-default-server-created.yaml']);

  const pqDefault = await load('pq-default-server-created.yaml');
  assert.equal(pqDefault.id, 'pqc.default.pq-default-server-created');
  assert.deepEqual(pqDefault.requirements, ['PQ-DEFAULT-local-policy-server-created']);
  assert.equal(pqDefault.profile, 'pqc');
  assert.deepEqual(pqDefault.profiles ?? [], ['hardening'], 'Branch B: also a hardening SHOULD');
  assert.equal(pqDefault.status, 'draft');
  assert.match(pqDefault.note ?? '', /OAUTH2_CONFORMANCE_SEED=examples\/seed-pqc-default\.yaml/);
  assert.match(pqDefault.note ?? '', /--only PQ-DEFAULT-local-policy-server-created/);
  const probe = pqDefault.steps.find((step) => step.use === 'check-alg-jwks');
  assert.equal(probe?.with?.require_pq_default, true);
  // Provenance: both documents must be HTTP captures, never literals.
  assert.equal(probe?.with?.metadata, '{{metadata}}');
  assert.equal(probe?.with?.jwks, '{{jwks}}');
  for (const id of ['discovery', 'jwks']) {
    const step = pqDefault.steps.find((candidate) => candidate.id === id);
    assert.ok(step, `${id} step must exist`);
    assert.ok(step.request?.path?.startsWith('/.well-known/'));
    assert.ok(Object.values(step.capture ?? {}).includes('text.body'), `${id} must capture text.body`);
  }

  const budget = await load('encoded-token-budget.yaml');
  assert.equal(budget.id, 'pqc.default.encoded-token-budget');
  assert.deepEqual(budget.requirements, ['PQ-SIZE-encoded-token-budget']);
  assert.equal(budget.profile, 'pqc');
  assert.equal(budget.status, 'draft');
  assert.match(budget.note ?? '', /ML-DSA-44/);
  assert.match(budget.note ?? '', /3309/);
  assert.match(budget.note ?? '', /4412/);
  const authorize = budget.steps.find((step) => step.use === 'login-and-authorize');
  const authorizeQuery = authorize?.with?.query as Record<string, unknown> | undefined;
  assert.equal(authorizeQuery?.client_id, 'client-mldsa65');
  assert.equal(authorizeQuery?.scope, 'openid');
  const token = budget.steps.find((step) => step.request?.path === '/oauth/token');
  assert.equal(token?.request?.method, 'POST');
  const authorizeExpect = budget.steps.find((step) => step.use === 'login-and-authorize');
  assert.equal((authorizeExpect?.expect?.redirect as { locationPrefix?: string } | undefined)?.locationPrefix, 'https://client.example/callback');
  const claims = budget.steps.find((step) => step.source === 'jwt.idt.payload');
  assert.deepEqual(claims?.assert?.json?.iss, '{{issuer}}');
  assert.deepEqual(claims?.assert?.json?.aud, { $regex: '^client-mldsa65$' });
  assert.equal(claims?.assert?.json?.nonce, 'n-pqc-encoded-token-budget');
  const verify = budget.steps.find((step) => step.use === 'verify-jws');
  assert.deepEqual(verify?.with?.algs, ['ML-DSA-65']);
  assert.equal(verify?.with?.expected_typ, 'JWT');
  assert.equal(verify?.with?.require_kid, true);
});

test('the checked-in pq-default probe passes only against a SUT with the ML-DSA-65 default', async () => {
  const scenario = await load('pq-default-server-created.yaml');
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const { publicKey: rsaPublic } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const akp = { ...publicKey.export({ format: 'jwk' }), kid: 'server-mldsa65', use: 'sig' };
  const rsa = { ...rsaPublic.export({ format: 'jwk' }), kid: 'server-rs256', alg: 'RS256', use: 'sig' };
  const withDefault = (mldsaAdvertised: boolean) => ({
    issuer: baseUrl,
    id_token_signing_alg_values_supported: mldsaAdvertised ? ['RS256', 'ML-DSA-65'] : ['RS256'],
    introspection_signing_alg_values_supported: mldsaAdvertised ? ['RS256', 'ML-DSA-65'] : ['RS256'],
  });
  let advertised = true;
  const fakeFetch = (async (input: string | URL | Request): Promise<Response> => {
    const url = new URL(String(input));
    if (url.pathname === '/.well-known/openid-configuration') return Response.json(withDefault(advertised));
    if (url.pathname === '/.well-known/jwks.json') return Response.json({ keys: [rsa, akp] });
    return new Response('not found', { status: 404 });
  }) as typeof fetch;
  const run = (sut: SutRuntime): Promise<RunReport> => runScenarios([scenario], {
    baseUrl, implementation: 'fake', contract: '0.1.0', fetchImpl: fakeFetch,
    helpers: { 'check-alg-jwks': checkAlgJwks }, sut,
  });

  const good = await run({ algAgility: {}, pqDefault: {} });
  assertClean(good.results[0]!, 'pq-default probe against a server-created ML-DSA-65 default');

  // Same checked-in scenario, missing capability: must fail closed, not pass.
  const unconfigured = await run({ algAgility: {} });
  assert.equal(unconfigured.results[0]?.outcome, 'deferred');
  assert.match(JSON.stringify(unconfigured.results[0]?.diffs), /pq-default is not configured/);

  // Same fixture and configuration, classical-only metadata: must fail closed.
  advertised = false;
  const classicalOnly = await run({ algAgility: {}, pqDefault: {} });
  assert.equal(classicalOnly.results[0]?.outcome, 'deferred');
  assert.match(JSON.stringify(classicalOnly.results[0]?.diffs), /requires ML-DSA-65 to be advertised/);
});

test('the checked-in encoded-token-budget scenario binds the exchange and enforces the Table 1 signature', async () => {
  const scenario = await load('encoded-token-budget.yaml');
  const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-65');
  const akp = { ...publicKey.export({ format: 'jwk' }), kid: 'server-mldsa65', alg: 'ML-DSA-65', use: 'sig' };
  const header = { alg: 'ML-DSA-65', typ: 'JWT', kid: akp.kid };
  const goodPayload = { iss: baseUrl, aud: 'client-mldsa65', nonce: 'n-pqc-encoded-token-budget' };
  // variant changes exactly one aspect of the returned token / exchange; the
  // checked-in scenario is run unmodified in every case.
  type Variant = 'good' | 'mis-sized' | 'whitespace-sig' | 'padded-header' | 'wrong-iss' | 'wrong-aud'
    | 'wrong-nonce' | 'empty-payload' | 'wrong-redirect' | 'empty-code';
  let variant: Variant = 'good';
  const code = 'code-pqc-budget';
  const b64header = b64(JSON.stringify(header));
  const signingInputFor = (payload: Record<string, unknown>): string => `${b64header}.${b64(JSON.stringify(payload))}`;
  const expectedAuthorization = new URLSearchParams({
    response_type: 'code', client_id: 'client-mldsa65', redirect_uri: 'https://client.example/callback',
    scope: 'openid', state: 's-pqc-encoded-token-budget', nonce: 'n-pqc-encoded-token-budget',
    code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256',
  });
  const expectedTokenForm = new URLSearchParams({
    grant_type: 'authorization_code', code, redirect_uri: 'https://client.example/callback',
    code_verifier: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
  });
  const seen: string[] = [];
  let lastReject: string | undefined;
  const reject = (reason: string): never => {
    lastReject = reason;
    throw new Error(`fake SUT: ${reason}`);
  };
  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    seen.push(`${init?.method ?? 'GET'} ${url.pathname}`);
    if (url.pathname === '/.well-known/openid-configuration') {
      return Response.json({ issuer: baseUrl, id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-65'] });
    }
    if (url.pathname === '/.well-known/jwks.json') return Response.json({ keys: [akp] });
    if (url.pathname === '/oauth/authorize') {
      if (init?.method !== 'GET') reject('authorize must be GET');
      for (const [key, value] of expectedAuthorization) {
        if (url.searchParams.get(key) !== value) reject(`authorize ${key} mismatch: ${url.searchParams.get(key)}`);
      }
      if (url.searchParams.has('logged_in')) {
        if (!String(new Headers(init?.headers).get('cookie') ?? '').includes('sid=pqc')) reject('authorize after login lacks session cookie');
        const location = variant === 'wrong-redirect'
          ? `https://attacker.example/callback?code=${code}&state=${url.searchParams.get('state')}`
          : `https://client.example/callback?code=${variant === 'empty-code' ? '' : code}&state=${url.searchParams.get('state')}`;
        return new Response(null, { status: 302, headers: { location } });
      }
      return new Response(null, { status: 302, headers: { location: `/auth/login?next=${encodeURIComponent(url.pathname + url.search)}`, 'set-cookie': 'sid=pqc' } });
    }
    if (url.pathname === '/auth/login' && init?.method === 'POST') {
      const form = new URLSearchParams(String(init.body));
      if (form.get('username') !== 'alice' || form.get('password') !== 'test-only-password') reject('login credentials mismatch');
      if (!String(new Headers(init?.headers).get('cookie') ?? '').includes('sid=pqc')) reject('login POST lacks session cookie');
      const authorize = new URL('/oauth/authorize', baseUrl);
      for (const [key, value] of expectedAuthorization) authorize.searchParams.set(key, value);
      authorize.searchParams.set('logged_in', '1');
      return new Response(null, { status: 302, headers: { location: `${authorize.pathname}${authorize.search}`, 'set-cookie': 'sid=pqc' } });
    }
    if (url.pathname === '/oauth/token' && init?.method === 'POST') {
      const headers = new Headers(init?.headers);
      const expectedBasic = `Basic ${Buffer.from('client-mldsa65:test-only-mldsa65-secret').toString('base64')}`;
      if (headers.get('authorization') !== expectedBasic) reject('token request basic credentials mismatch');
      const form = new URLSearchParams(String(init.body));
      for (const [key, value] of expectedTokenForm) {
        if (form.get(key) !== value) reject(`token form ${key} mismatch: ${form.get(key)}`);
      }
      if (variant === 'empty-code') reject('token endpoint must not be called with an empty code');
      const payload = variant === 'wrong-iss' ? { ...goodPayload, iss: 'https://attacker.example' }
        : variant === 'wrong-aud' ? { ...goodPayload, aud: 'client-other' }
        : variant === 'wrong-nonce' ? { ...goodPayload, nonce: 'n-other' }
        : variant === 'empty-payload' ? {} : goodPayload;
      const input = signingInputFor(payload);
      const raw = sign(null, Buffer.from(input), privateKey);
      assert.equal(raw.length, 3309, 'RFC 9964 Table 1 ML-DSA-65 signature');
      const sig = raw.toString('base64url');
      const signatureSegment = variant === 'mis-sized' ? Buffer.concat([raw.subarray(0, raw.length - 16)]).toString('base64url')
        : variant === 'whitespace-sig' ? `${sig} `
        : sig;
      const headerSegment = variant === 'padded-header' ? `${b64header}=` : b64header;
      return Response.json({ id_token: `${headerSegment}.${input.split('.')[1]}.${signatureSegment}` });
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;
  const run = (): ReturnType<typeof runScenarios> => runScenarios([scenario], {
    baseUrl, implementation: 'fake', contract: '0.1.0', fetchImpl: fakeFetch,
    helpers: { 'login-and-authorize': loginAndAuthorize, 'verify-jws': verifyJws }, sut: {},
  });

  assertClean((await run()).results[0]!, 'encoded-token-budget against a real ML-DSA-65 ID token');
  assert.deepEqual(seen, ['GET /.well-known/openid-configuration', 'GET /oauth/authorize', 'POST /auth/login', 'GET /oauth/authorize', 'POST /oauth/token', 'GET /.well-known/jwks.json']);

  const deferral = async (v: Variant, pattern: RegExp): Promise<void> => {
    variant = v;
    const result = (await run()).results[0]!;
    assert.equal(result.outcome, 'deferred', `${v} must not pass`);
    assert.match(JSON.stringify(result.diffs), pattern, `${v} diff`);
  };
  await deferral('mis-sized', /bad ML-DSA signature length/);
  await deferral('whitespace-sig', /not canonical compact serialization/);
  await deferral('padded-header', /not canonical compact serialization/);
  await deferral('wrong-iss', /claims-match\.iss/);
  await deferral('wrong-aud', /claims-match\.aud/);
  await deferral('wrong-nonce', /claims-match\.nonce/);
  await deferral('empty-payload', /claims-match\.(iss|aud|nonce)/);
  // A wrong callback fails the scenario's locationPrefix assertion; an empty
  // code is rejected by the fake SUT's token-request validation before any
  // token can be issued.
  variant = 'wrong-redirect';
  await deferral('wrong-redirect', /redirect\.location/);
  lastReject = undefined;
  variant = 'empty-code';
  await deferral('empty-code', /step threw: <redacted: step error>/);
  assert.match(lastReject ?? '', /token form code mismatch/);
  variant = 'good';
});
