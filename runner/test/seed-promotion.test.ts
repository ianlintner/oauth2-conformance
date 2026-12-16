/**
 * Regression tests for the C-V1-SEED/3 promotions. The eight scenarios must be
 * `stable` only while the archived evidence still shows a passing Rust run and
 * no contrary committed port outcome, and while their assertions are not
 * weakened. The full step flow (not just the final `expect`) and every distinct
 * requirement level are pinned so nobody "promotes" a scenario by deleting a
 * replay/revocation/negative step or by faking a token that is never usable.
 *
 * The promotion evidence lives at docs/evidence/<implementation>/*.json, outside
 * the collector-owned docs/reports/<implementation>/ tree, because
 * `pnpm conformance refresh-ports` deletes stale `*.json` there and rewrites its
 * SOURCE.md — a routine refresh must never delete this evidence (see finding in
 * the independent review of the promotion PR).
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
  /** Evidence report file name under docs/evidence/rust-oauth2-server/. */
  report: string;
  requirements: string[];
  /** Ordered step ids, pinning the full flow (not just the last step). */
  stepIds: string[];
  /** Assertion fragments (JSON of a step's expect/assert) that must be present. */
  guards: string[];
}

/**
 * A weakening a reviewer could sneak in is caught by these per-scenario guards:
 * a replay/revocation step removed, a positive control removed, an `$absent`
 * credential disclosure check removed, or a `$nonempty` issued-token check
 * relaxed back to the bare `"x"` presence-only placeholder. Each guard is the
 * JSON serialization of a step expectation that the scenario must still carry.
 */
const promotions: Promotion[] = [
  {
    id: 'token-lifecycle.client-credentials.no-client-auth',
    report: 'token-lifecycle.json',
    requirements: ['RFC6749-4.4.2-cc-client-authenticates'],
    stepIds: ['token'],
    guards: [
      '{"statusIn":[400,401],"json":{"error":"invalid_client","access_token":{"$absent":true},"refresh_token":{"$absent":true},"id_token":{"$absent":true}}}',
    ],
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
    stepIds: ['token', 'typ-present', 'alg-present', 'verify-signature'],
    guards: [
      '{"$nonempty":true}', // typ asserted non-empty
      '{"$nonempty":true}', // alg asserted non-empty
      'expected_typ',
      'RS256',
      'require_kid',
    ],
  },
  {
    id: 'token-lifecycle.refresh.no-client-authentication',
    report: 'token-lifecycle.json',
    requirements: ['RFC6749-6-refresh-client-authentication'],
    stepIds: ['auth', 'exchange', 'no-auth'],
    guards: [
      '{"access_token":{"$nonempty":true},"refresh_token":{"$nonempty":true},"token_type":"Bearer"}',
      '{"statusIn":[400,401],"json":{"error":"invalid_client","access_token":{"$absent":true},"refresh_token":{"$absent":true},"id_token":{"$absent":true}}}',
    ],
  },
  {
    id: 'token-lifecycle.revocation.code-replay-revokes-access-token-no-refresh-grant',
    report: 'token-lifecycle.json',
    requirements: ['RFC9700-2.1.1-code-replay-revokes-tokens'],
    stepIds: ['auth', 'exchange', 'access-token-active', 'replay', 'access-token-inactive'],
    guards: [
      '{"access_token":{"$nonempty":true}}',
      '{"active":true}', // positive control before replay
      '{"error":"invalid_grant","access_token":{"$absent":true},"refresh_token":{"$absent":true},"id_token":{"$absent":true}}',
      '{"active":false}', // must turn inactive after replay
    ],
  },
  {
    id: 'token-lifecycle.revocation.refresh-cascades-to-access',
    report: 'token-lifecycle.json',
    requirements: ['RFC7009-2.1-refresh-revocation-cascades'],
    stepIds: ['auth', 'exchange', 'access-token-active', 'revoke', 'introspect'],
    guards: [
      '{"access_token":{"$nonempty":true},"refresh_token":{"$nonempty":true},"token_type":"Bearer"}',
      '{"active":true}', // positive control before revocation
      '{"active":false}', // must turn inactive after revocation
    ],
  },
  {
    id: 'resource.indicators.client-credentials-invalid-target-fragment',
    report: 'resource.json',
    requirements: ['RFC8707-2-resource-invalid-target'],
    stepIds: ['cc-resource'],
    guards: [
      '{"error":"invalid_target","access_token":{"$absent":true},"refresh_token":{"$absent":true},"id_token":{"$absent":true}}',
    ],
  },
  {
    id: 'resource.indicators.client-credentials-invalid-target-relative',
    report: 'resource.json',
    requirements: ['RFC8707-2-resource-invalid-target'],
    stepIds: ['cc-resource'],
    guards: [
      '{"error":"invalid_target","access_token":{"$absent":true},"refresh_token":{"$absent":true},"id_token":{"$absent":true}}',
    ],
  },
  {
    id: 'hardening.holes.query-access-token-rejected',
    report: 'hardening.json',
    requirements: ['HARD-HOLE-query-access-token-rejected'],
    stepIds: ['auth', 'exchange', 'bearer-userinfo-accepted', 'query-token-userinfo'],
    guards: [
      '{"access_token":{"$nonempty":true}}',
      '{"status":200}', // bearer positive control must remain accepted
      '{"status":401}', // query token must remain rejected
    ],
  },
];

const evidenceDir = path.join(repoRoot, 'docs', 'evidence', 'rust-oauth2-server');
const portReportsDir = path.join(repoRoot, 'docs', 'reports');
const schemaDir = path.join(repoRoot, 'schemas');

// All distinct requirement levels across the eight promotions, pinned exactly.
const requiredLevels: Record<string, string> = {
  'RFC6749-4.4.2-cc-client-authenticates': 'MUST',
  'RFC6749-6-refresh-client-authentication': 'MUST',
  'RFC9068-2.1-jwt-signed': 'MUST',
  'RFC9068-2.1-jwt-alg-none': 'MUST NOT',
  'RFC9068-2.1-rs256-supported': 'MUST',
  'RFC9068-2.1-typ-header': 'MUST',
  'RFC9700-2.1.1-code-replay-revokes-tokens': 'SHOULD',
  'RFC7009-2.1-refresh-revocation-cascades': 'SHOULD',
  'RFC8707-2-resource-invalid-target': 'SHOULD',
  'HARD-HOLE-query-access-token-rejected': 'MAY',
};

interface CommittedReport {
  contract: string;
  implementation: string;
  profile: string;
  verdict?: string;
  failed?: number;
  results: Array<{ id: string; status: string; outcome: string }>;
}

async function json(file: string): Promise<CommittedReport> {
  return JSON.parse(await readFile(file, 'utf8')) as CommittedReport;
}

/** Serialize a step's `expect` (or `assert`) deterministically for guard matching. */
function serializedExpect(step: { expect?: unknown; assert?: unknown }): string[] {
  const values: unknown[] = [];
  if (step.expect !== undefined) values.push(step.expect);
  if (step.assert !== undefined) values.push(step.assert);
  return values.map((value) => JSON.stringify(value));
}

function serializedWith(step: { with?: unknown }): string {
  return step.with === undefined ? '' : JSON.stringify(step.with);
}

test('the eight C-V1-SEED/3 scenarios are stable with the pinned step flow and requirement IDs', () => {
  const byId = new Map(scenarios.map((s) => [s.id, s] as const));
  const levels = new Map(requirements.map((r) => [r.id, r.level] as const));
  for (const promotion of promotions) {
    const scenario = byId.get(promotion.id);
    assert.ok(scenario, `missing scenario ${promotion.id}`);
    assert.equal(scenario.status, 'stable', promotion.id);
    assert.deepEqual(scenario.requirements, promotion.requirements, `${promotion.id}: requirements changed`);
    assert.deepEqual(
      scenario.steps.map((step) => step.id),
      promotion.stepIds,
      `${promotion.id}: step flow changed (a replay/revocation/positive-control step may have been removed)`,
    );
    // Every guard must appear in some step's expectation, so a weakening
    // (removing a credential-disclosure `$absent`, relaxing `$nonempty` back to
    // the presence-only "x", or dropping a positive-control) fails the test.
    const haystack = scenario.steps.flatMap((step) => [...serializedExpect(step), serializedWith(step)]).join('\n');
    for (const guard of promotion.guards) {
      assert.ok(haystack.includes(guard), `${promotion.id}: missing assertion guard ${guard}`);
    }
  }
  // Requirement levels must never be raised or lowered to inflate coverage.
  for (const [id, level] of Object.entries(requiredLevels)) {
    assert.equal(levels.get(id), level, `requirement ${id} level`);
  }
  // No level from the promoted set is silently dropped from the catalog.
  assert.equal(Object.keys(requiredLevels).length, 10);
});

test('archived Rust evidence shows a passing, stable result for each promoted scenario', async () => {
  for (const reportName of new Set(promotions.map((p) => p.report))) {
    const file = path.join(evidenceDir, reportName);
    const data = await json(file);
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

test('no committed port report contradicts a promotion', async () => {
  const ids = new Set(promotions.map((p) => p.id));
  const files: string[] = [];
  async function walk(dir: string): Promise<void> {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.name.endsWith('.json')) files.push(full);
    }
  }
  await walk(portReportsDir);
  assert.ok(files.length >= 1, 'committed port reports must exist');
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

test('archived evidence provenance documents the local run, and lives outside the refresh-owned tree', async () => {
  const source = await readFile(path.join(evidenceDir, 'SOURCE.md'), 'utf8');
  assert.match(source, /271099d2454626c3be0c88666d3dbc0e0a934b38/);
  assert.match(source, /cargo build --locked/);
  assert.match(source, /OAUTH2_CONFORMANCE_SEED/);
  assert.match(source, /tls_client_auth_subject_dn/);
  assert.match(source, /outside the collector-owned/);
  // The evidence files must NOT be under docs/reports/<impl>/ (refresh-owned).
  assert.ok(path.relative(portReportsDir, path.join(evidenceDir, 'token-lifecycle.json')).startsWith('..'), 'evidence must sit outside docs/reports');
  // The refresh-owned rust report dir must not hand-carry the evidence JSONs.
  const rustReports = path.join(portReportsDir, 'rust-oauth2-server');
  let jsonCount = 0;
  for (const entry of await readdir(rustReports)) {
    if (entry.endsWith('.json')) jsonCount += 1;
  }
  assert.equal(jsonCount, 0, 'docs/reports/rust-oauth2-server must contain no hand-added evidence JSON (refresh-ports owns that tree)');
});
