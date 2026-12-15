/**
 * Committed port reports (D-REP-1/2):
 *  - `status` ingests docs/reports recursively by default and validates every
 *    ingested JSON file against schemas/report.schema.json.
 *  - a claimed port with no report at its pinned contract says so explicitly.
 *  - `refresh-ports` is a pure, local-only refresh of docs/ports and docs/reports.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, readFile, writeFile, readdir, chmod, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { refreshPorts } from '../src/refresh-ports.js';
import { computePortStatus, parsePortManifest, renderStatus, type PortReport } from '../src/status-report.js';
import type { Requirement } from '../src/requirement.js';

const runnerDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(runnerDir, '..');
const PIN = 'b'.repeat(40);
const SHA = 'a'.repeat(40);

/** Escape every regex metacharacter (including `\\`) so a literal string can be `assert.match`ed. */
function regexEscape(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function cli(args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { cwd: runnerDir });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString()));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

/** Run a bash script and return its exit code and combined output. */
function runSh(script: string): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn('bash', [script]);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString()));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

function report(implementation: string, profile: string, contract = PIN): PortReport {
  return {
    contract,
    implementation,
    profile,
    results: [
      { id: 'a.s1', status: 'stable', outcome: 'pass', profile },
      { id: 'a.s2', status: 'stable', outcome: 'fail', profile },
    ],
  };
}

/** A schema-complete version of the fixture report (what a port CI emits). */
function fullReport(implementation: string, profile: string, contract = PIN): object {
  return { ...report(implementation, profile, contract), executed: 2, passed: 1, failed: 1, deferred: 0, verdict: 'fail' };
}

async function withSchemas(root: string): Promise<void> {
  await mkdir(path.join(root, 'schemas'), { recursive: true });
  for (const name of await readdir(path.join(repoRoot, 'schemas'))) {
    await writeFile(path.join(root, 'schemas', name), await readFile(path.join(repoRoot, 'schemas', name), 'utf8'));
  }
}

async function statusFixture(): Promise<string> {
  const root = await mkdtemp(path.join(tmpdir(), 'reports-'));
  await withSchemas(root);
  await mkdir(path.join(root, 'scenarios'), { recursive: true });
  await mkdir(path.join(root, 'requirements'), { recursive: true });
  await mkdir(path.join(root, 'profiles'), { recursive: true });
  await mkdir(path.join(root, 'docs', 'ports'), { recursive: true });
  await writeFile(path.join(root, 'scenarios', 'a.yaml'), [
    'id: a.s1', 'profile: core', 'status: stable', 'requirements: [R-1]',
    'steps:', '  - id: token', '    request: { method: GET, path: /token }', '    expect: { status: 200 }', '',
  ].join('\n'));
  await writeFile(path.join(root, 'requirements', 'r.yaml'), [
    '- id: R-1', '  spec: RFC 0', '  clause: "1"', '  level: MUST', '  profile: core',
    '  summary: fixture requirement', '  link: https://example.test/', '',
  ].join('\n'));
  await writeFile(path.join(root, 'profiles', 'core.yaml'), ['id: core', 'title: Core', 'requirements: [R-1]', ''].join('\n'));
  await writeFile(path.join(root, 'docs', 'ports', 'alpha.yaml'), [
    `# snapshot: ianlintner/alpha@${'a'.repeat(40)}`,
    'implementation: alpha',
    `contract: ${PIN}`,
    'profiles: [core]',
    'deviations: []',
    '',
  ].join('\n'));
  return root;
}

test('status reads docs/reports recursively by default, and --reports overrides it', async () => {
  const root = await statusFixture();
  const reportsDir = path.join(root, 'docs', 'reports', 'alpha');
  await mkdir(reportsDir, { recursive: true });
  await writeFile(path.join(reportsDir, 'core.json'), JSON.stringify(fullReport('alpha', 'core')));
  await mkdir(path.join(root, 'docs'), { recursive: true });
  await writeFile(path.join(root, 'docs', 'STATUS.md'), '# stale\n');

  const written = await cli(['status', '--root', root]);
  assert.equal(written.code, 0, written.stdout + written.stderr);
  const markdown = await readFile(path.join(root, 'docs', 'STATUS.md'), 'utf8');
  assert.match(markdown, /claimed: 1 pass \/ 1 fail \/ 0 deferred/);

  // An explicit --reports dir still wins: an empty dir means bare claims.
  const empty = await mkdtemp(path.join(tmpdir(), 'no-reports-'));
  const overridden = await cli(['status', '--root', root, '--out', path.join(root, 'OVERRIDE.md'), '--reports', empty]);
  assert.equal(overridden.code, 0, overridden.stdout + overridden.stderr);
  const bare = await readFile(path.join(root, 'OVERRIDE.md'), 'utf8');
  assert.match(bare, /claimed \(no report at pin\)/);
  assert.doesNotMatch(bare, /pass \/ 1 fail/);
});

test('status fails on a schema-invalid report and prints its path', async () => {
  const root = await statusFixture();
  const reportsDir = path.join(root, 'docs', 'reports', 'alpha');
  await mkdir(reportsDir, { recursive: true });
  const invalid = path.join(reportsDir, 'core.json');
  await writeFile(invalid, JSON.stringify({ implementation: 'alpha', contract: PIN }));

  const result = await cli(['status', '--root', root]);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /INVALID/);
  assert.match(result.stderr, /docs\/reports\/alpha\/core\.json/);
});

test('a claimed port without a pinned report renders "claimed (no report at pin)"', () => {
  const manifest = parsePortManifest(`implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  const port = computePortStatus(manifest, [report('alpha', 'core', 'c'.repeat(40))], [] as Requirement[]);
  const markdown = renderStatus({ profiles: [{ id: 'core', stable: 1, referenceDeviation: 0, draft: 0, retired: 0, total: 1, coveredMust: 0, totalMust: 1, requirements: 1 }] }, [port]);
  assert.match(markdown, /claimed \(no report at pin\)/);
  assert.doesNotMatch(markdown, /\| claimed \|/);
});

test('refresh-ports writes manifests and reports from a local --from dir, dropping stale reports', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), [
    `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`,
  ].join(''));
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA, repository: 'ianlintner/alpha' }));
  await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(fullReport('alpha', 'core')));

  // A stale report for this implementation must be removed on refresh.
  await mkdir(path.join(root, 'docs', 'reports', 'alpha'), { recursive: true });
  await mkdir(path.join(root, 'docs', 'reports', 'other-port'), { recursive: true });
  await writeFile(path.join(root, 'docs', 'reports', 'alpha', 'old.json'), '{}');
  await writeFile(path.join(root, 'docs', 'reports', 'other-port', 'keep.json'), '{}');

  await mkdir(path.join(root, 'docs', 'ports'), { recursive: true });
  const result = await refreshPorts({ from, root });
  assert.deepEqual(result.updated, ['alpha']);
  assert.deepEqual(result.missing, []);

  const manifest = await readFile(path.join(root, 'docs', 'ports', 'alpha.yaml'), 'utf8');
  assert.ok(manifest.startsWith(`# snapshot: ianlintner/alpha@${SHA}\n`));
  assert.match(manifest, new RegExp(`contract: ${PIN}`));
  const reports = await readdir(path.join(root, 'docs', 'reports', 'alpha'));
  assert.deepEqual(reports, ['SOURCE.md', 'core.json']);
  assert.deepEqual(await readdir(path.join(root, 'docs', 'reports', 'other-port')), ['keep.json']);

  // Idempotent: a second refresh produces identical bytes.
  await refreshPorts({ from, root });
  assert.equal(await readFile(path.join(root, 'docs', 'ports', 'alpha.yaml'), 'utf8'), manifest);
});

test('refresh-ports lists ports without a downloaded artifact and refreshes their claims from main', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'missing');
  await mkdir(repoDir, { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: missing\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA, repository: 'ianlintner/missing' }));
  const result = await refreshPorts({ from, root });
  assert.deepEqual(result.missing, ['ianlintner/missing']);
  assert.equal(result.updated.length, 0);
  const manifest = await readFile(path.join(root, 'docs', 'ports', 'missing.yaml'), 'utf8');
  assert.ok(manifest.startsWith(`# snapshot: ianlintner/missing@${SHA}\n`));
});

test('refresh-ports removes a stale manifest whose filename predates the implementation rename', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(repoDir, { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha-server\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  await mkdir(path.join(root, 'docs', 'ports'), { recursive: true });
  await writeFile(path.join(root, 'docs', 'ports', 'alpha.yaml'), `# snapshot: ianlintner/alpha@${'c'.repeat(40)}\nimplementation: alpha-server\ncontract: ${PIN}\nprofiles: [core]\n`);
  await refreshPorts({ from, root });
  assert.deepEqual(await readdir(path.join(root, 'docs', 'ports')), ['alpha-server.yaml']);
});

test('refresh-ports rejects an invalid artifact without touching the checkout', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  await writeFile(path.join(repoDir, 'reports', 'core.json'), '{"implementation":"alpha"}');
  await assert.rejects(refreshPorts({ from, root }), /INVALID/);
  await assert.rejects(readFile(path.join(root, 'docs', 'ports', 'alpha.yaml')));
});

test('CLI help advertises refresh-ports', async () => {
  const result = await cli(['help']);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /refresh-ports/);
});

test('refresh-ports rejects an unsafe implementation name', async () => {
  for (const impl of ['.', '..', '../x', 'Alpha', 'a b']) {
    const from = await mkdtemp(path.join(tmpdir(), 'from-'));
    const root = await mkdtemp(path.join(tmpdir(), 'out-'));
    await withSchemas(root);
    const repoDir = path.join(from, 'ianlintner', 'alpha');
    await mkdir(repoDir, { recursive: true });
    await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: ${impl}\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
    await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
    await assert.rejects(refreshPorts({ from, root }), /unsafe implementation name/);
  }
});

test('refresh-ports rejects a report whose implementation differs from its manifest', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  // A Python report labeled for a different implementation must not be filed
  // under `alpha` (both may pin the same contract revision).
  await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(fullReport('python-oauth2-server', 'core')));
  await assert.rejects(refreshPorts({ from, root }), /declares implementation "python-oauth2-server"/);
  // Nothing was written for a rejected input.
  await assert.rejects(readFile(path.join(root, 'docs', 'ports', 'alpha.yaml')));
});

test('refresh-ports leaves the checkout untouched on a mixed valid/invalid batch', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  await mkdir(path.join(root, 'docs', 'ports'), { recursive: true });

  // A valid port that already has a committed manifest.
  await mkdir(path.join(root, 'docs', 'reports', 'valid'), { recursive: true });
  await writeFile(path.join(root, 'docs', 'ports', 'valid.yaml'), `implementation: valid\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  const validDir = path.join(from, 'ianlintner', 'valid');
  await mkdir(path.join(validDir, 'reports'), { recursive: true });
  await writeFile(path.join(validDir, 'conformance.yaml'), `implementation: valid\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(validDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  await writeFile(path.join(validDir, 'reports', 'core.json'), JSON.stringify(fullReport('valid', 'core')));

  // A second, invalid port (bad JSON report) that sorts after `valid`.
  const badDir = path.join(from, 'ianlintner', 'zzz');
  await mkdir(path.join(badDir, 'reports'), { recursive: true });
  await writeFile(path.join(badDir, 'conformance.yaml'), `implementation: zzz\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(badDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  await writeFile(path.join(badDir, 'reports', 'core.json'), '{"implementation":"zzz"}');

  await assert.rejects(refreshPorts({ from, root }), /INVALID/);

  // The valid port's already-committed manifest and reports are untouched.
  assert.match(await readFile(path.join(root, 'docs', 'ports', 'valid.yaml'), 'utf8'), /implementation: valid/);
  assert.deepEqual(await readdir(path.join(root, 'docs', 'reports', 'valid')), []);
  assert.deepEqual(await readdir(path.join(root, 'docs', 'ports')), ['valid.yaml']);
});

test('status rejects a report with a result missing its profile', async () => {
  const root = await statusFixture();
  const reportsDir = path.join(root, 'docs', 'reports', 'alpha');
  await mkdir(reportsDir, { recursive: true });
  const malformed = {
    ...fullReport('alpha', 'core'),
    results: [{ id: 'a.s1', status: 'stable', outcome: 'pass' }], // no `profile`
  };
  await writeFile(path.join(reportsDir, 'core.json'), JSON.stringify(malformed));

  const result = await cli(['status', '--root', root]);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /INVALID/);
});

test('refresh-ports refuses two inputs that declare the same implementation', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  for (const repo of ['alpha', 'beta']) {
    const repoDir = path.join(from, 'ianlintner', repo);
    await mkdir(path.join(repoDir, 'reports'), { recursive: true });
    await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: shared\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
    await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
    await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(fullReport('shared', 'core')));
  }
  await assert.rejects(refreshPorts({ from, root }), /declared by both/);
  // Nothing was written for the ambiguous target.
  await assert.rejects(readFile(path.join(root, 'docs', 'ports', 'shared.yaml')));
});

test('refresh-ports writes SOURCE.md with the run URL and head SHA from run.json', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  const runUrl = 'https://github.com/ianlintner/alpha/actions/runs/12345';
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA, repository: 'ianlintner/alpha', run_id: 12345, run_url: runUrl }));
  await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(fullReport('alpha', 'core')));

  await refreshPorts({ from, root });
  const source = await readFile(path.join(root, 'docs', 'reports', 'alpha', 'SOURCE.md'), 'utf8');
  assert.match(source, /Source repository: https:\/\/github\.com\/ianlintner\/alpha/);
  assert.match(source, new RegExp('Run: ' + regexEscape(runUrl)));
  assert.match(source, new RegExp('Head SHA: `' + SHA + '`'));
  // The table row renders `core.json | <runUrl> | <40-hex SHA>` with backticks around the
  // file name and SHA; regexEscape escapes every metacharacter (including `\`) in the URL.
  const tableRow = '`core.json` | ' + runUrl + ' | `' + SHA + '`';
  assert.match(source, new RegExp(regexEscape(tableRow)));
});

test('a refreshed report is consumed by status end-to-end', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await statusFixture();
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(fullReport('alpha', 'core')));

  await refreshPorts({ from, root });

  // status (recursively reading docs/reports) must now surface the measured
  // pass/fail counts, not the bare "no report at pin" claim.
  const result = await cli(['status', '--root', root]);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  const markdown = await readFile(path.join(root, 'docs', 'STATUS.md'), 'utf8');
  assert.match(markdown, /claimed: 1 pass \/ 1 fail \/ 0 deferred/);
  assert.doesNotMatch(markdown, /claimed \(no report at pin\)/);
});

test('refresh-ports rejects a run.json with an invalid repository or run_url', async () => {
  for (const run of [
    { head_sha: SHA, repository: 'not a repo' },
    { head_sha: SHA, run_url: 'https://github.com/\tbad' },
    { head_sha: SHA, run_url: 'file:///etc/passwd' },
  ]) {
    const from = await mkdtemp(path.join(tmpdir(), 'from-'));
    const root = await mkdtemp(path.join(tmpdir(), 'out-'));
    await withSchemas(root);
    const repoDir = path.join(from, 'ianlintner', 'alpha');
    await mkdir(repoDir, { recursive: true });
    await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
    await writeFile(path.join(repoDir, 'run.json'), JSON.stringify(run));
    await assert.rejects(refreshPorts({ from, root }), /invalid repository|invalid run_url/);
  }
});

test('status rejects a report filed under a directory that does not match its implementation', async () => {
  const root = await statusFixture();
  // A report declaring `alpha` but dropped under `rust-oauth2-server/` (a
  // mislabeled artifact) must not populate `alpha`'s counts.
  const reportsDir = path.join(root, 'docs', 'reports', 'rust-oauth2-server');
  await mkdir(reportsDir, { recursive: true });
  await writeFile(path.join(reportsDir, 'core.json'), JSON.stringify(fullReport('alpha', 'core')));

  const result = await cli(['status', '--root', root]);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /declares implementation "alpha" but is filed under rust-oauth2-server/);
});

test('status rejects a non-wildcard report whose result profile disagrees with the report profile', async () => {
  const root = await statusFixture();
  // A core report whose single failing result has a typo'd profile ("corre")
  // must be rejected, not silently dropped (which would hide the failure).
  const reportsDir = path.join(root, 'docs', 'reports', 'alpha');
  await mkdir(reportsDir, { recursive: true });
  await writeFile(
    path.join(reportsDir, 'core.json'),
    JSON.stringify({
      ...fullReport('alpha', 'core'),
      results: [{ id: 'a.s1', status: 'stable', outcome: 'fail', profile: 'corre' }],
    }),
  );

  const result = await cli(['status', '--root', root]);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /report profile is "core" but a result declares profile "corre"/);
});

test('status rejects a report at an unexpected depth (not <impl>/<report>.json)', async () => {
  const root = await statusFixture();
  // A nested custom layout (two levels below docs/reports) is not the canonical
  // shape and must fail with a targeted layout error, not an impl mismatch.
  const nestedDir = path.join(root, 'docs', 'reports', 'x', 'nested');
  await mkdir(nestedDir, { recursive: true });
  await writeFile(path.join(nestedDir, 'core.json'), JSON.stringify(fullReport('alpha', 'core')));

  const result = await cli(['status', '--root', root]);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /expected reports layout/);
});

test('refresh-ports rejects a partly nested artifact instead of deleting its nested reports', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports', 'nested'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA, run_id: 1, run_url: 'https://github.com/ianlintner/alpha/actions/runs/1' }));
  // One top-level report and one nested report: stale cleanup would otherwise
  // delete the nested `operations.json` it never saw.
  await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(fullReport('alpha', 'core')));
  const operations = { ...fullReport('alpha', 'operations'), profile: 'operations', results: [{ id: 'a.s2', status: 'stable', outcome: 'fail', profile: 'operations' }] };
  await writeFile(path.join(repoDir, 'reports', 'nested', 'operations.json'), JSON.stringify(operations));

  // A committed report that must survive the rejected refresh.
  await mkdir(path.join(root, 'docs', 'reports', 'alpha'), { recursive: true });
  await writeFile(path.join(root, 'docs', 'reports', 'alpha', 'core.json'), JSON.stringify(fullReport('alpha', 'core')));

  await assert.rejects(refreshPorts({ from, root }), /nested report .* is not a top-level \*\.json/);
  assert.deepEqual(await readdir(path.join(root, 'docs', 'reports', 'alpha')), ['core.json']);
});

test('refresh-ports rejects a report with a result profile that disagrees with the report profile', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  // A core report whose result is mistyped "other": `status` would refuse to read
  // it (silently dropping the failure), so refresh must reject it before writing.
  await writeFile(
    path.join(repoDir, 'reports', 'core.json'),
    JSON.stringify({ ...fullReport('alpha', 'core'), results: [{ id: 'a.s1', status: 'stable', outcome: 'fail', profile: 'other' }] }),
  );

  await assert.rejects(refreshPorts({ from, root }), /report profile is "core" but a result declares profile "other"/);
  await assert.rejects(readFile(path.join(root, 'docs', 'ports', 'alpha.yaml')));
});

test('refresh-ports rejects an unredacted $absent diff (older runner) instead of committing the secret', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  // A report whose result carries a failed `$absent` diff with the RAW value
  // (e.g. produced by a runner pinned before the redaction): ingestion must not
  // copy the secret verbatim into docs/reports.
  const unredacted = {
    ...fullReport('alpha', 'core'),
    results: [
      {
        id: 'a.s1',
        status: 'stable',
        outcome: 'fail' as const,
        profile: 'core',
        diffs: [{ path: 'client_secret', expected: '$absent', actual: 'hunter2-token', reason: 'unexpected field present' }],
      },
    ],
  };
  await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(unredacted));

  await assert.rejects(refreshPorts({ from, root }), /\$absent diff whose actual value is not redacted/);
  // Nothing was written, so the secret never reaches docs/reports.
  await assert.rejects(readFile(path.join(root, 'docs', 'ports', 'alpha.yaml')));
  await assert.rejects(readFile(path.join(root, 'docs', 'reports', 'alpha', 'core.json')));
});

test('refresh-ports accepts a redacted $absent diff', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  const redacted = {
    ...fullReport('alpha', 'core'),
    results: [
      {
        id: 'a.s1',
        status: 'stable',
        outcome: 'fail' as const,
        profile: 'core',
        diffs: [{ path: 'client_secret', expected: '$absent', actual: '<redacted: forbidden member present>', reason: 'unexpected field present' }],
      },
    ],
  };
  await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(redacted));

  const result = await refreshPorts({ from, root });
  assert.deepEqual(result.updated, ['alpha']);
  const written = await readFile(path.join(root, 'docs', 'reports', 'alpha', 'core.json'), 'utf8');
  // The redaction marker, not the raw value, is what gets committed.
  assert.ok(written.includes('<redacted: forbidden member present>'));
  assert.ok(!written.includes('hunter2-token'));
});

test('refresh-ports rejects a symlinked report JSON (fail closed, never silently skip)', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  // A real report file, symlinked into reports/ under a .json name: readdir's
  // withFileTypes reports it as neither file nor directory, so without the
  // guard it would be silently dropped (never ingested, never flagged nested).
  const real = path.join(repoDir, 'real-core.json');
  await writeFile(real, JSON.stringify(fullReport('alpha', 'core')));
  await symlink(real, path.join(repoDir, 'reports', 'core.json'));

  await assert.rejects(refreshPorts({ from, root }), /unexpected symlink in report input/);
  await assert.rejects(readFile(path.join(root, 'docs', 'ports', 'alpha.yaml')));
});

test('refresh-ports rejects an unrecognized artifact layout before mutation', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports', 'nested'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  // A run was recorded (run_url set) but the artifact nested its JSON one
  // directory deep, so there is no top-level *.json report.
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA, run_id: 1, run_url: 'https://github.com/ianlintner/alpha/actions/runs/1' }));
  await writeFile(path.join(repoDir, 'reports', 'nested', 'core.json'), JSON.stringify(fullReport('alpha', 'core')));

  // A committed report that would be deleted if the layout were read as "missing".
  await mkdir(path.join(root, 'docs', 'reports', 'alpha'), { recursive: true });
  await writeFile(path.join(root, 'docs', 'reports', 'alpha', 'core.json'), JSON.stringify(fullReport('alpha', 'core')));

  await assert.rejects(refreshPorts({ from, root }), /unrecognized artifact layout/);
  // The committed report survived.
  assert.deepEqual(await readdir(path.join(root, 'docs', 'reports', 'alpha')), ['core.json']);
});

test('refresh-ports refuses to overwrite a snapshot written by a different repository', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha-fork');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: python-oauth2-server\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA }));
  await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(fullReport('python-oauth2-server', 'core')));

  // An existing committed snapshot for the same implementation, from a different owner/repo.
  await mkdir(path.join(root, 'docs', 'ports'), { recursive: true });
  await writeFile(
    path.join(root, 'docs', 'ports', 'python-oauth2-server.yaml'),
    `# snapshot: ianlintner/python-oauth2-server@${'c'.repeat(40)}\nimplementation: python-oauth2-server\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`,
  );
  await mkdir(path.join(root, 'docs', 'reports', 'python-oauth2-server'), { recursive: true });
  await writeFile(path.join(root, 'docs', 'reports', 'python-oauth2-server', 'core.json'), JSON.stringify(fullReport('python-oauth2-server', 'core')));

  await assert.rejects(refreshPorts({ from, root }), /records source ianlintner\/python-oauth2-server/);
  // The existing snapshot header and report are untouched.
  assert.match(
    await readFile(path.join(root, 'docs', 'ports', 'python-oauth2-server.yaml'), 'utf8'),
    /# snapshot: ianlintner\/python-oauth2-server@/,
  );
  assert.deepEqual(await readdir(path.join(root, 'docs', 'reports', 'python-oauth2-server')), ['core.json']);
});

test('refresh-ports rejects a run.json repository that disagrees with its input directory', async () => {
  const from = await mkdtemp(path.join(tmpdir(), 'from-'));
  const root = await mkdtemp(path.join(tmpdir(), 'out-'));
  await withSchemas(root);
  const repoDir = path.join(from, 'ianlintner', 'alpha');
  await mkdir(path.join(repoDir, 'reports'), { recursive: true });
  await writeFile(path.join(repoDir, 'conformance.yaml'), `implementation: alpha\ncontract: ${PIN}\nprofiles: [core]\ndeviations: []\n`);
  // The directory is ianlintner/alpha but run.json names a different repository;
  // the provenance and overwrite guard would otherwise disagree on the source.
  await writeFile(path.join(repoDir, 'run.json'), JSON.stringify({ head_sha: SHA, repository: 'ianlintner/other' }));
  await writeFile(path.join(repoDir, 'reports', 'core.json'), JSON.stringify(fullReport('alpha', 'core')));

  await assert.rejects(refreshPorts({ from, root }), /repository ianlintner\/other, but the input directory is ianlintner\/alpha/);
  await assert.rejects(readFile(path.join(root, 'docs', 'ports', 'alpha.yaml')));
});

// The collector drains the `gh --paginate` run list into a file BEFORE selecting
// the first run with an artifact, and `select_run_with_artifact` walks every
// artifact page (`gh api --paginate .../artifacts?per_page=100`). Both matter
// under `set -o pipefail`: piping a still-writing `gh --paginate` producer into
// an early-returning reader SIGPIPEs the producer (the round-3 regression), and
// a matching artifact on a later page must still be found (the round-2
// pagination fix). This test exercises the collector's *production* functions
// verbatim (sourced from scripts/collect-port-reports.sh at runtime) against a
// stubbed `gh`, so reverting either fix changes the sourced code and fails the
// test.
test('collector selects the qualifying run/artifact from paginated gh output', async () => {
  const repoRoot = path.resolve(runnerDir, '..');
  const collector = await readFile(path.join(repoRoot, 'scripts', 'collect-port-reports.sh'), 'utf8');
  const lines = collector.split('\n');

  const start = lines.findIndex((line) => line.startsWith('list_successful_main_runs()'));
  const stop = lines.findIndex((line) => line.startsWith('write_claims_only()'));
  assert.ok(start !== -1 && stop !== -1 && start < stop, 'collector function markers not found');
  const funcs = lines.slice(start, stop).join('\n');

  const work = await mkdtemp(path.join(tmpdir(), 'collect-'));
  const bin = path.join(work, 'bin');
  await mkdir(bin, { recursive: true });

  // A stubbed `gh` emulating `gh api --paginate ... --jq <expr>`: it emits the
  // already-jq-extracted lines. The runs list puts the only qualifying run (99)
  // LAST (as if it lived on a later page), so a selector that stops at the first
  // candidate would miss it. The artifacts endpoint returns no artifact for any
  // run except 99, which reports a live `conformance-report` artifact id.
  const ghStub = path.join(bin, 'gh');
  await writeFile(
    ghStub,
    [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      'path=""',
      'for a in "$@"; do case "$a" in *"actions"*) path="$a";; esac; done',
      'case "$path" in',
      // Only the qualifying run (99) has the live artifact. The `--jq` expression
      // already selected `.name == "conformance-report" and .expired == false`,
      // so the stub emits just the `.id` (one id = the artifact) or nothing.
      // The artifacts cases must precede `*runs*` (an artifacts URL also contains
      // "runs").
      '  */runs/99/artifacts*)',
      '    printf "167\\n"',
      '    ;;',
      '  *artifacts*)',
      '    printf ""',
      '    ;;',
      '  *runs*)',
      '    printf "10\\tbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\\thttps://github.com/ianlintner/demo/actions/runs/10\\n"',
      '    printf "20\\tcccccccccccccccccccccccccccccccccccccccc\\thttps://github.com/ianlintner/demo/actions/runs/20\\n"',
      '    printf "99\\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\thttps://github.com/ianlintner/demo/actions/runs/99\\n"',
      '    ;;',
      'esac',
      'exit 0',
    ].join('\n'),
  );
  await chmod(ghStub, 0o755);

  const script = path.join(work, 'production-select.sh');
  await writeFile(
    script,
    [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      'export PATH="' + bin + ':$PATH"',
      funcs,
      '',
      // The collector's real orchestration: list runs to a file (draining the
      // producer), then select from the file.
      'repo="demo" workflow_id="ci"',
      'runs_file="$(mktemp)"',
      'list_successful_main_runs "$repo" "$workflow_id" > "$runs_file"',
      'selected="$(select_run_with_artifact "$repo" < "$runs_file")"',
      'printf "selected=%s\\n" "$selected"',
      '',
    ].join('\n'),
  );
  await chmod(script, 0o755);

  const result = await runSh(script);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  // The qualifying run (99, the only one with a live artifact) was selected even
  // though it is the last record in the run list, proving the run list was fully
  // drained to the file (no early-return SIGPIPE) and the artifact list was
  // queried for each candidate until the artifact-bearing run was found.
  assert.match(result.stdout, /selected=99\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\thttps:\/\/github\.com\/ianlintner\/demo\/actions\/runs\/99/);
});
