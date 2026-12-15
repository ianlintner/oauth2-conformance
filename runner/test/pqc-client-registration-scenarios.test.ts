/**
 * Regression tests for the C-PQ/4 draft scenarios under scenarios/pqc/client
 * and scenarios/pqc/registration. Drafts defer on failure, so schema validation
 * alone cannot catch a wrong matcher or a requirement that forbids behaviour
 * an RFC explicitly permits. These tests parse the checked-in scenarios and
 * run the DCR scenario end-to-end against a fake SUT that exercises the
 * substitution permitted by RFC 7591 section 3.2.2.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { runScenarios } from '../src/runner.js';
import { parseScenario } from '../src/scenario.js';

const repository = path.resolve(import.meta.dirname, '../..');

async function loadScenario(relative: string) {
  const text = await readFile(path.join(repository, 'scenarios/pqc', relative), 'utf8');
  return parseScenario(parseYaml(text));
}

const scenarios = [
  ['client/id-token-mldsa65.yaml', 'PQ-CLIENT-id-token-signed-response-alg-ml-dsa', 'ML-DSA-65'],
  ['client/id-token-mldsa87.yaml', 'PQ-CLIENT-id-token-signed-response-alg-ml-dsa', 'ML-DSA-87'],
  ['client/classical-pin-es384.yaml', 'PQ-FALLBACK-classical-published-and-selectable', 'ES384'],
  ['registration/existing-client-unchanged.yaml', 'PQ-CLIENT-id-token-signed-response-alg-ml-dsa', 'ES384'],
  ['registration/dcr-mldsa.yaml', 'PQ-CLIENT-id-token-signed-response-alg-ml-dsa', undefined],
] as const;

test('every C-PQ/4 scenario is a pqc draft citing the PQ seed and the right requirement', async () => {
  for (const [file, requirement, alg] of scenarios) {
    const scenario = await loadScenario(file);
    assert.equal(scenario.status, 'draft', file);
    assert.equal(scenario.profile, 'pqc', file);
    assert.deepEqual(scenario.requirements, [requirement], file);
    assert.match(scenario.note ?? '', /examples\/seed-pqc\.yaml/, `${file} must name the seed`);
    if (alg !== undefined) {
      const verify = scenario.steps.find((step) => step.use === 'verify-jws');
      assert.ok(verify, `${file} must verify a JWS`);
      assert.deepEqual(verify.with?.algs, [alg], file);
      assert.equal(verify.with?.expected_typ, 'JWT', file);
      assert.equal(verify.with?.require_kid, true, file);
    }
  }
});

test('the DCR scenario requests ML-DSA-65, does not assert a substituted response member, and rejects ML-DSA-999', async () => {
  const scenario = await loadScenario('registration/dcr-mldsa.yaml');
  const positive = scenario.steps.find((step) => step.id === 'register-mldsa65');
  const negative = scenario.steps.find((step) => step.id === 'reject-unknown-mldsa999');
  assert.ok(positive?.request, 'positive DCR step must be a request');
  assert.ok(negative?.request, 'negative DCR step must be a request');
  assert.equal(
    (positive.request.json as Record<string, unknown>)?.id_token_signed_response_alg,
    'ML-DSA-65',
  );
  assert.equal(positive.expect?.status, 201);
  // RFC 7591 3.2.2 permits the AS to substitute a valid value; asserting the
  // echoed member here would fail a compliant server.
  assert.deepEqual(Object.keys(positive.expect?.json ?? {}), ['client_id']);
  assert.equal(
    (negative.request.json as Record<string, unknown>)?.id_token_signed_response_alg,
    'ML-DSA-999',
  );
  assert.equal(negative.expect?.status, 400);
  assert.equal((negative.expect?.json as Record<string, unknown>)?.error, 'invalid_client_metadata');
});

test('the DCR draft passes against a compliant SUT that substitutes a valid alg in its 201 response', async () => {
  const scenario = await loadScenario('registration/dcr-mldsa.yaml');
  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    if (url.pathname === '/.well-known/openid-configuration') {
      return Response.json({ issuer: 'http://localhost:8080', id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-65'] });
    }
    if (url.pathname === '/connect/register') {
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      if (body.id_token_signed_response_alg === 'ML-DSA-999') {
        return Response.json({ error: 'invalid_client_metadata' }, { status: 400 });
      }
      // RFC 7591 3.2.2 substitution: requested ML-DSA-65, registered RS256.
      return Response.json({ client_id: 'dyn-pqc-1', id_token_signed_response_alg: 'RS256' }, { status: 201 });
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;

  const report = await runScenarios([scenario], {
    baseUrl: 'http://localhost:8080', implementation: 'fake', contract: '0.1.0',
    fetchImpl: fakeFetch, helpers: {}, sut: {},
  });
  assert.deepEqual(report.results[0]?.diffs ?? [], [], JSON.stringify(report.results[0]?.diffs));
  assert.equal(report.results[0]?.outcome, 'pass');
});
