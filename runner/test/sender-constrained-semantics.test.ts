/**
 * Semantic guards for the sender-constrained scenarios (contract v0.5).
 *
 * Scenarios are draft unless validated against a real SUT. The guards stop them from asserting a rejection
 * for the wrong reason, which would be false MUST coverage. A scenario may only become stable after it
 * actually passes on a SUT (DPoP: Rust reference; RFC 8705 mTLS: Go SUT PR #48, one SUT only).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { loadScenarios } from '../src/loader.js';
import type { Scenario, ScenarioStep } from '../src/scenario.js';

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const all = (await loadScenarios(path.join(repoRoot, 'scenarios', 'sender-constrained'))).filter((s) => s.profile === 'sender-constrained');
const byId = new Map(all.map((s) => [s.id, s]));
const get = (id: string): Scenario => {
  const found = byId.get(`sender-constrained.${id}`);
  assert.ok(found, `missing scenario ${id}`);
  return found;
};
const text = (step: ScenarioStep) => JSON.stringify(step);
const userinfoSteps = (s: Scenario) => s.steps.filter((st) => st.request?.path === '/oauth/userinfo');

/** Scenarios validated against a real SUT: DPoP on Rust + Python origin/main (dpop-proof helper), RFC 8705 mTLS on Go PR #48 cfe1b3d2. Any other scenario stays draft. */
const VALIDATED_STABLE = [
  'dpop.token-type-dpop', 'dpop.jti-required', 'dpop.jti-replay', 'dpop.htm-binding',
  'dpop.htu-binding', 'dpop.typ-header', 'dpop.iat-stale', 'dpop.signature-verified',
  'abuse.invalid-client-401', 'dpop.replay-in-memory', 'dpop.discovery-alg-values',
  'dpop.use-dpop-nonce', 'dpop.nonce-response-header',
  // C-V1-PROMOTE-A/7: live dual-SUT pass (Rust d63ffc6, Python a794e7e).
  'dpop.htu-query-ignored', 'dpop.cnf-jkt-binding', 'dpop.nonce-retry',
  'mtls.cnf-x5t', 'mtls.discovery-cert-bound', 'mtls.resource-cert-must-match', 'mtls.tls-client-auth-dn',
  'mtls.endpoint-aliases-metadata',
].map((id) => `sender-constrained.${id}`);

/** Every promoted DPoP scenario except metadata discovery must produce its proofs in-scenario. */
const PROMOTED_DPOP = VALIDATED_STABLE.filter((id) => id.startsWith('sender-constrained.dpop.') && id !== 'sender-constrained.dpop.discovery-alg-values');
const CAPTURED = /\{\{(\w+)\}\}/g;
const capturedVariables = (s: Scenario): Set<string> => new Set(s.steps.flatMap((st) => Object.keys(st.capture ?? {})));

test('only the SUT-validated scenarios (Rust + Python dpop-proof, Go mTLS) are stable; the rest stay draft', () => {
  for (const s of all) assert.equal(s.status, VALIDATED_STABLE.includes(s.id) ? 'stable' : 'draft', s.id);
  for (const id of VALIDATED_STABLE) assert.ok(byId.has(id), id);
});

test('nonce scenarios assert a nonempty DPoP-Nonce response header and no leaked access token on the use_dpop_nonce step', () => {
  for (const id of ['dpop.use-dpop-nonce', 'dpop.nonce-response-header', 'dpop.nonce-retry', 'dpop.forged-nonce', 'dpop.stale-nonce']) {
    const s = get(id);
    const step = s.steps.find((st) => st.request?.path === '/oauth/token' && st.expect?.status === 400);
    assert.ok(step, `${id} has a use_dpop_nonce token step`);
    assert.deepEqual(
      (step.expect as { headers?: Record<string, unknown> } | undefined)?.headers?.['dpop-nonce'],
      { $nonempty: true },
      `${id} token step must assert a nonempty dpop-nonce header`,
    );
    assert.deepEqual(
      (step.expect as { json?: Record<string, unknown> } | undefined)?.json?.access_token,
      { $absent: true },
      `${id} token step must not leak an access_token`,
    );
  }
});

test('stable dpop-proof scenarios sign their proof first and send it, one deliberate difference from the valid control', () => {
  // The original token-endpoint scenarios capture a single `proof_value` and
  // send it in the DPoP header; later scenarios use several named captures.
  for (const id of ['dpop.token-type-dpop', 'dpop.jti-required', 'dpop.jti-replay', 'dpop.htm-binding', 'dpop.htu-binding', 'dpop.typ-header', 'dpop.iat-stale', 'dpop.signature-verified']) {
    const s = get(id);
    assert.equal(s.steps[0]?.use, 'dpop-proof', s.id);
    assert.ok(s.steps.some((st) => st.request?.headers?.dpop === '{{proof_value}}'), s.id);
  }
  const control = byId.get('sender-constrained.dpop.token-type-dpop')!;
  assert.equal(control.steps.at(-1)?.expect?.status, 200, 'positive control: the unmodified proof is accepted');
});

test('promoted nonce scenarios start with dpop-nonce-mode and sign every DPoP proof in-scenario', () => {
  for (const id of ['dpop.use-dpop-nonce', 'dpop.nonce-response-header']) {
    const s = get(id);
    assert.equal(s.steps[0]?.use, 'dpop-nonce-mode', `${id} must enable nonce mode first`);
    assert.ok(s.steps.some((st) => st.use === 'dpop-proof'), `${id} must sign its proof in-scenario`);
    assert.equal(s.steps.at(-1)?.use, 'dpop-nonce-mode', `${id} must disable nonce mode last`);
    assert.equal(s.steps.at(-1)?.with?.required, false, `${id} must reset nonce mode`);
  }
});

test('every promoted DPoP scenario produces its proofs via dpop-proof and has no unbound proof placeholders', () => {
  for (const id of PROMOTED_DPOP) {
    const s = byId.get(id)!;
    assert.ok(s.steps.some((st) => st.use === 'dpop-proof'), `${id} must sign its proofs in-scenario`);
    const captures = capturedVariables(s);
    for (const match of text(s).matchAll(CAPTURED)) {
      const name = match[1];
      if (name?.startsWith('proof')) assert.ok(captures.has(name), `${id} uses unbound variable ${name}`);
    }
  }
  const discovery = get('dpop.discovery-alg-values');
  assert.ok(!discovery.steps.some((st) => st.use !== undefined), 'metadata discovery needs no proof helper');
});

test('no resource step presents a client_credentials token to /oauth/userinfo', () => {
  for (const s of all) {
    if (userinfoSteps(s).length === 0) continue;
    assert.ok(!s.steps.some((st) => text(st).includes('client_credentials')), `${s.id} uses client_credentials with userinfo`);
    assert.ok(s.steps.some((st) => st.use === 'login-and-authorize' && JSON.stringify(st.with).includes('openid')), `${s.id} needs an openid user token`);
  }
});

test('resource rejection scenarios carry a positive control before the mutated request', () => {
  for (const id of ['dpop.ath-mismatch', 'dpop.wrong-key', 'dpop.ath-required', 'mtls.resource-cert-must-match']) {
    const s = get(id);
    const resource = s.steps.filter((st) => st.request?.path === '/oauth/userinfo' || (st.use === 'mtls-request' && JSON.stringify(st.with).includes('/oauth/userinfo')));
    assert.ok(resource.length >= 2, `${id} needs control + mutation`);
    assert.equal(resource[0]!.expect?.status, 200, `${id} first resource request must succeed`);
    assert.equal(resource[resource.length - 1]!.expect?.status, 401, `${id} mutated request must fail`);
  }
});

test('mTLS scenarios use a certificate-bearing transport helper and never DPoP', () => {
  for (const s of all.filter((x) => x.id.startsWith('sender-constrained.mtls.') && !x.id.endsWith('discovery-cert-bound') && !x.id.endsWith('endpoint-aliases-metadata'))) {
    assert.ok(s.steps.some((st) => st.use === 'mtls-request'), `${s.id} must send a client certificate`);
    assert.ok(!s.steps.some((st) => /dpop/i.test(text(st))), `${s.id} must not use DPoP`);
  }
  const dn = get('mtls.tls-client-auth-dn');
  assert.ok(dn.steps.some((st) => st.expect?.status === 200), 'DN scenario needs a positive control');
});

test('non-promoted nonce and dpop_jkt scenarios stay draft with an honest note', () => {
  for (const id of ['dpop.forged-nonce', 'dpop.stale-nonce', 'dpop.authorize-dpop-jkt']) {
    const s = get(id);
    assert.equal(s.status, 'draft', id);
    assert.match(s.note ?? '', /draft|Draft|NOT promoted/, id);
  }
});

test('authorization-code redemption uses the client that authorized the code (client-a, not client-cc)', () => {
  // The code belongs to client-a (grant_types: authorization_code, refresh_token).
  // client-cc only has client_credentials, so redeeming with its Basic credential
  // would make a negative control fail for invalid_client instead of the binding
  // under test, and the positive control could never pass on a correct SUT.
  const clientABasic = 'Basic ' + Buffer.from('client-a:test-only-secret').toString('base64');
  const clientCcBasic = 'Basic ' + Buffer.from('client-cc:test-only-cc-secret').toString('base64');
  for (const s of all) {
    for (const st of s.steps) {
      const form = st.request?.form;
      if (typeof form !== 'object' || form === null || Array.isArray(form) || form.grant_type !== 'authorization_code') continue;
      assert.ok(!Object.hasOwn(form, 'client_id'), `${s.id}.${st.id}: do not restate client_id beside Basic auth`);
      const auth = st.request?.headers?.authorization ?? (st.use === 'mtls-request' ? undefined : undefined);
      assert.notEqual(auth, clientCcBasic, `${s.id}.${st.id}: client-cc cannot redeem an authorization_code`);
      if (auth !== undefined) assert.equal(auth, clientABasic, `${s.id}.${st.id}: redeem as the authorizing client`);
    }
  }
  const jkt = get('dpop.authorize-dpop-jkt');
  assert.ok(jkt.steps.some((st) => st.use === 'login-and-authorize' && JSON.stringify(st.with).includes('"client_id":"client-a"')));
  for (const st of jkt.steps.filter((st) => st.request !== undefined)) {
    assert.equal(st.request?.headers?.authorization, clientABasic, `dpop.authorize-dpop-jkt.${st.id}`);
  }
});

test('the stale-nonce draft note cites the committed MUST-only coverage figure', () => {
  assert.match(get('dpop.stale-nonce').note ?? '', /12\/22 \(54\.5%\)/);
  assert.doesNotMatch(get('dpop.stale-nonce').note ?? '', /14\/22/);
});

test('mtls.endpoint-aliases-metadata is a discovery metadata check, not a certificate-presenting mtls-request', () => {
  const s = get('mtls.endpoint-aliases-metadata');
  assert.equal(s.status, 'stable');
  assert.ok(s.steps.some((st) => st.request?.path === '/.well-known/oauth-authorization-server'));
  assert.ok(!s.steps.some((st) => st.use !== undefined), 'no mtls-request transport helper');
  const aliases = (s.steps[0]?.expect as { json?: Record<string, unknown> } | undefined)?.json?.mtls_endpoint_aliases as Record<string, unknown> | undefined;
  assert.deepEqual(aliases?.token_endpoint, { $nonempty: true });
});

test('DPoP-Nonce presence uses a header capture, not a literal $nonempty header', () => {
  for (const s of all) for (const st of s.steps) assert.notEqual(st.expect?.headers?.['dpop-nonce'], '$nonempty', `${s.id}.${st.id}`);
  for (const id of ['dpop.use-dpop-nonce', 'dpop.nonce-response-header', 'dpop.forged-nonce', 'dpop.stale-nonce']) {
    assert.ok(get(id).steps.some((st) => st.capture?.nonce === 'header.dpop-nonce'), id);
  }
});

test('htu-query-ignored differs from htu-binding: a query on the request URI must not break a matching htu', () => {
  const q = get('dpop.htu-query-ignored');
  assert.ok(q.steps.some((st) => st.request?.query !== undefined && st.expect?.status === 200));
  assert.notDeepEqual(q.steps.map(text), get('dpop.htu-binding').steps.map(text));
});

test('token-sender-constrained shows bearer downgrade is rejected, not just issuance', () => {
  const s = get('dpop.token-sender-constrained');
  assert.ok(userinfoSteps(s).some((st) => /^Bearer /.test(st.request?.headers?.authorization ?? '') && st.expect?.status === 401));
  assert.ok(userinfoSteps(s).some((st) => /^DPoP /.test(st.request?.headers?.authorization ?? '') && st.expect?.status === 200));
});

test('jwk-usable-algorithm isolates symmetric-algorithm confusion from signature verification', () => {
  const s = get('dpop.jwk-usable-algorithm');
  const symmetric = s.steps.find((st) => st.id === 'proof-symmetric');
  assert.equal(symmetric?.use, 'dpop-proof');
  assert.equal(symmetric?.with?.tamper, 'hs256_with_pub', 'real HMAC-SHA256 proof, not a header-only alg override');
  assert.equal(symmetric?.with?.alg, undefined, 'do not set a signing-family alg alongside hs256_with_pub');
  assert.equal(s.steps.find((st) => st.id === 'proof-private')?.with?.private_jwk, true);
  assert.equal(s.steps.find((st) => st.id === 'token')?.expect?.status, 200, 'positive control');
  for (const id of ['symmetric-alg', 'private-key-jwk']) {
    const step = s.steps.find((st) => st.id === id);
    assert.equal(step?.expect?.status, 400, `${id} rejection`);
    assert.deepEqual((step?.expect?.json as Record<string, unknown> | undefined)?.access_token, { $absent: true }, `${id} leaks no token`);
  }
  assert.doesNotMatch(s.note ?? '', /changes only the JOSE header/, 'stale header-only caveat must be removed');
});

test('cnf-jkt-binding compares introspection cnf.jkt with the thumbprint captured from the signing helper', () => {
  const s = get('dpop.cnf-jkt-binding');
  const proof = s.steps.find((st) => st.use === 'dpop-proof');
  assert.equal(proof?.capture?.expected_jkt, 'body.jkt', 'must capture the JWK thumbprint, not only the proof');
  const introspect = s.steps.find((st) => st.id === 'introspect');
  assert.equal(introspect?.request?.path, '/oauth/introspect');
  assert.deepEqual(introspect?.request?.form, { token: '{{at}}' });
  assert.deepEqual(Object.keys(introspect?.request?.headers ?? {}), ['authorization'], 'RFC 9449 §6.2: caller authentication only, no DPoP proof');
  assert.match(introspect?.request?.headers?.authorization ?? '', /^Basic \S+$/);
  assert.deepEqual(introspect?.expect?.json, { active: true, cnf: { jkt: '{{expected_jkt}}' } });
});

test('replay variants use restart and per-instance controls', () => {
  assert.ok(get('dpop.replay-restart').steps.some((st) => st.use === 'sut-restart'));
  const x = get('dpop.replay-cross-instance').steps.filter((st) => st.use === 'request-on-instance');
  assert.ok(x.length >= 2);
  assert.notEqual(JSON.stringify(x[0]!.with?.instance), JSON.stringify(x[x.length - 1]!.with?.instance));
});

test('placeholder-only scenarios are draft and say so (a bare 200 is not evidence)', () => {
  for (const id of ['abuse.rate-limit-per-client', 'abuse.success-not-counted']) {
    const s = get(id);
    assert.equal(s.status, 'draft', id);
    assert.match(s.note ?? '', /NOT coverage/, id);
    assert.match(s.note ?? '', /placeholder/, id);
    assert.ok(s.steps.some((st) => st.expect?.status === 401), `${id} must exercise a failed-auth step, not only a 200`);
  }
  const cnf = get('mtls.cnf-x5t');
  assert.equal(cnf.status, 'stable');
  assert.ok(cnf.steps.some((st) => JSON.stringify(st.assert ?? {}).includes('x5t#S256')), 'cnf-x5t must assert the cnf claim, not only issuance');
  assert.match(cnf.note ?? '', /NOT evidence of binding/);
});

test('cnf-x5t compares the exact DER thumbprint computed by the x5t-s256 helper', () => {
  const cnf = get('mtls.cnf-x5t');
  assert.ok(cnf.steps.some((st) => st.use === 'x5t-s256' && st.capture?.expected_thumb === 'body.x5t_s256'), 'must capture the helper thumbprint of the certificate it presents');
  assert.ok(cnf.steps.some((st) => JSON.stringify(st.assert ?? {}).includes('"x5t#S256":"{{expected_thumb}}"')), 'assert must require equality with the captured thumbprint, not just a string');
});

test('declared-but-unimplemented helpers defer, never pass (draft scenarios cannot become false evidence)', async () => {
  const { runScenarios } = await import('../src/runner.js');
  const fetchImpl = (async () => new Response('{}', { status: 200 })) as typeof fetch;
  for (const s of all.filter((x) => x.status === 'draft' && x.steps.some((st) => st.use !== undefined && !['login-and-authorize'].includes(st.use)))) {
    const report = await runScenarios([s], { baseUrl: 'http://sut.invalid', implementation: 'fake', contract: '0.5.0', fetchImpl, helpers: {} });
    assert.equal(report.results[0]!.outcome, 'deferred', s.id);
    assert.notEqual(report.verdict === 'pass' && report.passed > 0, true, s.id);
  }
});

test('runner transmits request headers, content-type and URL-encoded form body (kills header-drop / form-drop mutations)', async () => {
  const { runScenarios } = await import('../src/runner.js');
  const seen: Array<{ url: string; method?: string; headers: Record<string, string>; body?: string }> = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    seen.push({ url, ...(init.method !== undefined ? { method: init.method } : {}), headers: { ...(init.headers as Record<string, string>) }, ...(typeof init.body === 'string' ? { body: init.body } : {}) });
    return new Response('{"token_type":"DPoP","access_token":"x"}', { status: 200, headers: { 'content-type': 'application/json' } });
  }) as unknown as typeof fetch;
  const scenario: Scenario = {
    id: 'test.sender.capture', requirements: ['R'], profile: 'sender-constrained', status: 'stable',
    steps: [{ id: 's', request: { method: 'POST', path: '/oauth/token', query: { probe: '1' }, headers: { authorization: 'Basic abc', dpop: 'proof.jwt.value' }, form: { grant_type: 'client_credentials', scope: 'a b' } }, expect: { status: 200 } }],
  };
  const report = await runScenarios([scenario], { baseUrl: 'http://sut.invalid', implementation: 'fake', contract: '0.5.0', fetchImpl });
  assert.equal(report.results[0]!.outcome, 'pass');
  assert.equal(seen.length, 1);
  const req = seen[0]!;
  assert.equal(req.url, 'http://sut.invalid/oauth/token?probe=1');
  assert.equal(req.method, 'POST');
  assert.equal(req.headers['authorization'], 'Basic abc');
  assert.equal(req.headers['dpop'], 'proof.jwt.value');
  assert.equal(req.headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(new URLSearchParams(req.body).get('grant_type'), 'client_credentials');
  assert.equal(new URLSearchParams(req.body).get('scope'), 'a b');
});
