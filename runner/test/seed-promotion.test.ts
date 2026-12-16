/**
 * Regression tests for the C-V1-SEED/3 promotions. The eight scenarios must be
 * `stable` only while committed evidence still shows a passing Rust run and no
 * contrary committed port outcome. Assertions and requirement IDs/levels are
 * pinned here so nobody "promotes" a scenario by weakening its checks.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFile, readdir } from 'node:fs/promises';
import { loadRequirements, loadScenarios } from '../src/loader.js';
import { validateReport } from '../src/schema-validate.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const scenarios = await loadScenarios(path.join(repoRoot, 'scenarios'));
const requirements = await loadRequirements(path.join(repoRoot, 'requirements'));

interface Promotion {
  id: string;
  report: string;
  requirements: string[];
  lastExpect: unknown;
}

const promotions: Promotion[] = [
  {
    id: 'token-lifecycle.client-credentials.no-client-auth',
    report: 'token-lifecycle.json',
    requirements: ['RFC6749-4.4.2-cc-client-authenticates'],
    lastExpect: { status: 401, json: { error: 'invalid_client' } },
  },
  {
    id: 'token-lifecycle.jwt.header-typ-and-signature',
    report: 'token-lifecycle.json',
    requirements: [
      'RFC9068-2.1-typ-header',
      'RFC9068-2.1-jwt-signed',
      'RFC9068-2.1-jwt-alg-none',
      'RFC9068-2.1-rs256-supported',
    ],
    lastExpect: { status: 200, json: { access_token: 'x', token_type: 'Bearer' } },
  },
  {
    id: 'token-lifecycle.refresh.no-client-authentication',
    report: 'token-lifecycle.json',
    requirements: ['RFC6749-6-refresh-client-authentication'],
    lastExpect: { status: 401, json: { error: 'invalid_client' } },
  },
  {
    id: 'token-lifecycle.revocation.code-replay-revokes-access-token-no-refresh-grant',
    report: 'token-lifecycle.json',
    requirements: ['RFC9700-2.1.1-code-replay-revokes-tokens'],
    lastExpect: { status: 200, json: { active: false } },
  },
  {
    id: 'token-lifecycle.revocation.refresh-cascades-to-access',
    report: 'token-lifecycle.json',
    requirements: ['RFC7009-2.1-refresh-revocation-cascades'],
    lastExpect: { status: 200, json: { active: false } },
  },
  {
    id: 'resource.indicators.client-credentials-invalid-target-fragment',
    report: 'resource.json',
    requirements: ['RFC8707-2-resource-invalid-target'],
    lastExpect: { status: 400, json: { error: 'invalid_target' } },
  },
  {
    id: 'resource.indicators.client-credentials-invalid-target-relative',
    report: 'resource.json',
    requirements: ['RFC8707-2-resource-invalid-target'],
    lastExpect: { status: 400, json: { error: 'invalid_target' } },
  },
  {
    id: 'hardening.holes.query-access-token-rejected',
    report: 'hardening.json',
    requirements: ['HARD-HOLE-query-access-token-rejected'],
    lastExpect: { status: 401 },
  },
];

const reportsDir = path.join(repoRoot, 'docs', 'reports');
const schemaDir = path.join(repoRoot, 'schemas');

interface CommittedReport {
  contract: string;
  implementation: string;
  profile: string;
  verdict?: string;
  failed?: number;
  results: Array<{ id: string; status: string; outcome: string }>;
}

async function json(pathParts: string[]): Promise<CommittedReport> {
  return JSON.parse(await readFile(path.join(repoRoot, ...pathParts), 'utf8')) as CommittedReport;
}

test('the eight C-V1-SEED/3 scenarios are stable with unchanged assertions and requirement IDs', () => {
  const byId = new Map(scenarios.map((s) => [s.id, s] as const));
  const levels = new Map(requirements.map((r) => [r.id, r.level] as const));
  for (const promotion of promotions) {
    const scenario = byId.get(promotion.id);
    assert.ok(scenario, `missing scenario ${promotion.id}`);
    assert.equal(scenario.status, 'stable', promotion.id);
    assert.deepEqual(scenario.requirements, promotion.requirements, `${promotion.id}: requirements changed`);
    assert.deepEqual(scenario.steps.at(-1)?.expect, promotion.lastExpect, `${promotion.id}: assertion weakened`);
    assert.match(scenario.note ?? '', /C-V1-SEED\/3/, `${promotion.id}: promotion rationale missing`);
    assert.match(scenario.note ?? '', new RegExp(promotion.report), `${promotion.id}: evidence report not cited`);
  }
  // Requirement levels must never be raised or lowered to inflate coverage.
  assert.equal(levels.get('HARD-HOLE-query-access-token-rejected'), 'MAY');
  assert.equal(levels.get('RFC8707-2-resource-invalid-target'), 'SHOULD');
  assert.equal(levels.get('RFC7009-2.1-refresh-revocation-cascades'), 'SHOULD');
  assert.equal(levels.get('RFC9700-2.1.1-code-replay-revokes-tokens'), 'SHOULD');
  assert.equal(levels.get('RFC9068-2.1-rs256-supported'), 'MUST');
});

test('committed Rust reports show a passing, stable result for each promoted scenario', async () => {
  for (const reportName of new Set(promotions.map((p) => p.report))) {
    const file = path.join('docs', 'reports', 'rust-oauth2-server', reportName);
    const data = await json([file]);
    assert.deepEqual(await validateReport(schemaDir, data, file), [], `${file} must match report.schema.json`);
    assert.equal(data.implementation, 'rust-oauth2-server', file);
    assert.equal(data.verdict, 'pass', file);
    assert.equal(data.failed, 0, file);
    const results = new Map((data.results as Array<{ id: string; status: string; outcome: string }>).map((r) => [r.id, r]));
    for (const promotion of promotions.filter((p) => p.report === reportName)) {
      const result = results.get(promotion.id);
      assert.ok(result, `${file} missing ${promotion.id}`);
      assert.equal(result.outcome, 'pass', `${file}: ${promotion.id}`);
      assert.equal(result.status, 'stable', `${file}: ${promotion.id}`);
    }
  }
});

test('no committed report contradicts a promotion', async () => {
  const ids = new Set(promotions.map((p) => p.id));
  const files: string[] = [];
  async function walk(dir: string): Promise<void> {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.name.endsWith('.json')) files.push(full);
    }
  }
  await walk(reportsDir);
  assert.ok(files.length >= 3, 'the expected committed reports must exist');
  for (const file of files) {
    const data = JSON.parse(await readFile(file, 'utf8')) as {
      results?: Array<{ id: string; outcome: string }>;
    };
    for (const result of data.results ?? []) {
      if (!ids.has(result.id)) continue;
      assert.notEqual(result.outcome, 'fail', `${file} records a failure for ${result.id}`);
      assert.notEqual(result.outcome, 'deferred', `${file} records a deferral for ${result.id}`);
    }
  }
});

test('Rust report provenance documents the local run and the trimmed-seed caveat', async () => {
  const source = await readFile(
    path.join(repoRoot, 'docs', 'reports', 'rust-oauth2-server', 'SOURCE.md'),
    'utf8',
  );
  assert.match(source, /271099d2454626c3be0c88666d3dbc0e0a934b38/);
  assert.match(source, /cargo build --locked/);
  assert.match(source, /OAUTH2_CONFORMANCE_SEED/);
  assert.match(source, /tls_client_auth_subject_dn/);
  assert.match(source, /does not count them as measured port results/);
});
