/**
 * Black-box CLI self-test: spawns the real CLI process against a local HTTP
 * server, once with a known-matching SUT and once with a known-mismatching one,
 * proving fixture expectations are wired into the process exit status.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { generateKeyPairSync } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const runnerDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(runnerDir, '..');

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

async function listen(status: number, body: unknown): Promise<{ server: Server; url: string }> {
  const server = createServer((_req, res) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

async function scenarioDir(): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'conf-'));
  await mkdir(path.join(dir, 'scenarios'), { recursive: true });
  await writeFile(
    path.join(dir, 'scenarios', 'a.yaml'),
    [
      'id: selftest.invalid-client',
      'requirements: [RFC6749-5.2-invalid-client]',
      'profile: core',
      'status: stable',
      'steps:',
      '  - id: token',
      '    request: { method: POST, path: /oauth/token, form: { grant_type: client_credentials } }',
      '    expect: { status: 401, json: { error: invalid_client } }',
      '',
    ].join('\n'),
  );
  return path.join(dir, 'scenarios');
}

async function twoScenarioDir(): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'conf2-'));
  await mkdir(path.join(dir, 'scenarios'), { recursive: true });
  await writeFile(
    path.join(dir, 'scenarios', 'only.yaml'),
    [
      'id: selftest.pq-default',
      'requirements: [PQ-DEFAULT-local-policy-server-created]',
      'profile: pqc',
      'status: stable',
      'steps:',
      '  - id: probe',
      '    request: { method: GET, path: /health }',
      '    expect: { status: 200 }',
      '',
    ].join('\n'),
  );
  await writeFile(
    path.join(dir, 'scenarios', 'other.yaml'),
    [
      'id: selftest.other',
      'requirements: [OTHER-requirement-id]',
      'profile: pqc',
      'status: stable',
      'steps:',
      '  - id: probe',
      '    request: { method: GET, path: /health }',
      '    expect: { status: 200 }',
      '',
    ].join('\n'),
  );
  return path.join(dir, 'scenarios');
}

test('CLI exits 0 when the SUT matches the scenario (known match)', async () => {
  const { server, url } = await listen(401, { error: 'invalid_client' });
  try {
    const result = await cli(['run', '--base-url', url, '--scenarios', await scenarioDir()]);
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /PASS selftest\.invalid-client/);
  } finally {
    server.close();
  }
});

test('CLI exits 1 when the SUT mismatches the scenario (known mismatch)', async () => {
  const { server, url } = await listen(200, { access_token: 'x' });
  try {
    const result = await cli(['run', '--base-url', url, '--scenarios', await scenarioDir()]);
    assert.equal(result.code, 1, result.stdout + result.stderr);
    assert.match(result.stdout, /FAIL selftest\.invalid-client/);
  } finally {
    server.close();
  }
});

test('CLI validate passes on the repository data files', async () => {
  const result = await cli([
    'validate',
    '--scenarios', path.join(repoRoot, 'scenarios'),
    '--requirements', path.join(repoRoot, 'requirements'),
    '--profiles', path.join(repoRoot, 'profiles'),
  ]);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /validate: OK/);
});

test('CLI usage error exits 2', async () => {
  const result = await cli(['bogus']);
  assert.equal(result.code, 2);
});

test('CLI --only selects exactly the named requirement scenarios', async () => {
  const { server, url } = await listen(200, {});
  try {
    const scenarios = await twoScenarioDir();
    // No --only: both scenarios run.
    const all = await cli(['run', '--base-url', url, '--scenarios', scenarios]);
    assert.equal(all.code, 0, all.stdout + all.stderr);
    assert.match(all.stdout, /PASS selftest\.pq-default/);
    assert.match(all.stdout, /PASS selftest\.other/);

    // --only selects exactly the PQ-DEFAULT requirement scenario.
    const pq = await cli(['run', '--base-url', url, '--scenarios', scenarios, '--only', 'PQ-DEFAULT-local-policy-server-created']);
    assert.equal(pq.code, 0, pq.stdout + pq.stderr);
    assert.match(pq.stdout, /PASS selftest\.pq-default/);
    assert.doesNotMatch(pq.stdout, /selftest\.other/, 'an unselected scenario must not run');
    const executed = (pq.stdout.match(/executed=(\d+)/) ?? [])[1];
    assert.equal(executed, '1', 'exactly one scenario executes under --only');

    // An unknown requirement id selects nothing: exit 1 (no stable scenario
    // executed is not conformance evidence), but no crash.
    const unknown = await cli(['run', '--base-url', url, '--scenarios', scenarios, '--only', 'NOPE-not-a-requirement']);
    assert.equal(unknown.code, 1);
    assert.match(unknown.stdout, /executed=0/);

    // An empty (or comma-only) --only must be rejected as a usage error, never
    // normalized to [] and silently interpreted as "run every scenario".
    const empty = await cli(['run', '--base-url', url, '--scenarios', scenarios, '--only', '']);
    assert.equal(empty.code, 2, empty.stdout + empty.stderr);
    assert.match(empty.stdout + empty.stderr, /--only requires at least one nonempty REQUIREMENT id/);
    const commaOnly = await cli(['run', '--base-url', url, '--scenarios', scenarios, '--only', ',']);
    assert.equal(commaOnly.code, 2, commaOnly.stdout + commaOnly.stderr);
    assert.match(commaOnly.stdout + commaOnly.stderr, /--only requires at least one nonempty REQUIREMENT id/);
  } finally {
    server.close();
  }
});

test('CLI runs the pq-default harness command end-to-end: check-alg-jwks require_pq_default with --sut-config pqDefault/algAgility', async () => {
  // A mock SUT that provisions a server-created ML-DSA-65 default: discovery
  // advertises ML-DSA-65 and the JWKS publishes an AKP ML-DSA-65 key, with
  // `issuer` derived from the SUT's own served origin (a real SUT publishes
  // its own issuer). The scenario drives `use: check-alg-jwks` with
  // `require_pq_default: true` through the real CLI, with `--sut-config`
  // carrying both `algAgility: {}` and `pqDefault: {}`, and `--only` selecting
  // the PQ-DEFAULT requirement — the harness command shape of
  // contract/sut-interface.md section 7.16.
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const akp = { ...publicKey.export({ format: 'jwk' }), kid: 'server-mldsa65', use: 'sig' };
  const { publicKey: rsaPublic } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsa = { ...rsaPublic.export({ format: 'jwk' }), kid: 'server-rs256', alg: 'RS256', use: 'sig' };
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration') {
      // Self-referential issuer: whatever origin this SUT is served from.
      return res.end(JSON.stringify({
        issuer: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
        id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-65'],
        introspection_signing_alg_values_supported: ['RS256', 'ML-DSA-65'],
      }));
    }
    if (req.url === '/.well-known/foreign-configuration') {
      // A separate endpoint whose issuer is a *different* origin: capturing it
      // and feeding it to check-alg-jwks proves the provenance check fails
      // closed against a document not served by the SUT under test itself.
      return res.end(JSON.stringify({
        issuer: 'http://127.0.0.1:1',
        id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-65'],
        introspection_signing_alg_values_supported: ['RS256', 'ML-DSA-65'],
      }));
    }
    if (req.url === '/.well-known/jwks.json') return res.end(JSON.stringify({ keys: [rsa, akp] }));
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'not_found' }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const dir = await mkdtemp(path.join(tmpdir(), 'pq-default-'));
  await mkdir(path.join(dir, 'scenarios'), { recursive: true });
  const scenarioPath = path.join(dir, 'scenarios', 'pq-default.yaml');
  const stepsHeader = [
    'id: pqc.default.pq-default-server-created',
    'requirements: [PQ-DEFAULT-local-policy-server-created]',
    'profile: pqc',
    'status: stable',
    'steps:',
    '  - id: discovery',
    '    request: { method: GET, path: /.well-known/openid-configuration }',
    '    expect: { status: 200, json: { id_token_signing_alg_values_supported: { $contains: ML-DSA-65 } } }',
    '    capture: { metadata: text.body }',
    '  - id: jwks',
    '    request: { method: GET, path: /.well-known/jwks.json }',
    '    expect: { status: 200, json: { keys: { $nonempty: true } } }',
    '    capture: { jwks: text.body }',
    '  - id: cross-check',
    '    use: check-alg-jwks',
    '    with:',
    '      metadata: ',
    '      jwks: "{{jwks}}"',
    '      require_pq_default: true',
    '    expect: { status: 200, json: { checked: true } }',
    '',
  ];
  const scenario = (metadataLine: string, discoveryLine: string) =>
    stepsHeader.map((line) => {
      if (line === '      metadata: ') return `      metadata: ${metadataLine}`;
      if (line === '    request: { method: GET, path: /.well-known/openid-configuration }') return `    request: { method: GET, path: ${discoveryLine} }`;
      return line;
    }).join('\n');
  const sutConfig = path.join(dir, 'sut-config.yaml');
  await writeFile(sutConfig, 'algAgility: {}\npqDefault: {}\n');
  const runArgs = [
    'run', '--base-url', url,
    '--scenarios', path.join(dir, 'scenarios'),
    '--requirements', path.join(repoRoot, 'requirements'),
    '--only', 'PQ-DEFAULT-local-policy-server-created',
    '--sut-config', sutConfig,
  ];
  try {
    // Positive: the SUT's own captured issuer matches the base URL.
    await writeFile(scenarioPath, scenario('"{{metadata}}"', '/.well-known/openid-configuration'));
    const result = await cli(runArgs);
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /PASS pqc\.default\.pq-default-server-created/);
    assert.match(result.stdout, /executed=1/);

    // Negative: a *captured* metadata document whose issuer is a different
    // SUT's origin fails closed, proving the check binds the captured document
    // to the SUT under test in this run (not any issuer the harness happened to
    // capture). The document still travels as a {{var}} capture, only from a
    // foreign endpoint.
    // PQ-DEFAULT-local-policy-server-created is SHOULD-level, so a stable
    // scenario on a recommendation/optional policy that fails its checks is
    // reported `deferred` (visible) rather than `fail` (build-breaking) — the
    // "only MUST and MUST NOT entries gate a pass" rule. The provenance check
    // still fails closed (it must not PASS), and the mismatch is still printed.
    await writeFile(scenarioPath, scenario('"{{metadata}}"', '/.well-known/foreign-configuration'));
    const foreign = await cli(runArgs);
    assert.equal(foreign.code, 0, foreign.stdout + foreign.stderr);
    assert.match(foreign.stdout, /DEFER pqc\.default\.pq-default-server-created/);
    assert.match(foreign.stdout, /issuer does not exactly match the SUT base URL/);
  } finally {
    server.close();
  }
});

test('CLI status --check passes on the checked-in docs/STATUS.md', async () => {
  const result = await cli(['status', '--root', repoRoot, '--check']);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /is up to date/);
});

test('CLI status --check exits 1 when STATUS.md is stale or missing, and status writes a file that then passes', async () => {
  const out = path.join(await mkdtemp(path.join(tmpdir(), 'status-')), 'STATUS.md');
  const missing = await cli(['status', '--root', repoRoot, '--out', out, '--check']);
  assert.equal(missing.code, 1, missing.stdout + missing.stderr);
  assert.match(missing.stderr, /is stale/);
  assert.match(missing.stderr, /pnpm conformance status --root \.\./);

  await writeFile(out, '# hand-edited\n', 'utf8');
  const stale = await cli(['status', '--root', repoRoot, '--out', out, '--check']);
  assert.equal(stale.code, 1, stale.stdout + stale.stderr);

  const written = await cli(['status', '--root', repoRoot, '--out', out]);
  assert.equal(written.code, 0, written.stdout + written.stderr);
  const fresh = await cli(['status', '--root', repoRoot, '--out', out, '--check']);
  assert.equal(fresh.code, 0, fresh.stdout + fresh.stderr);
});

test('the stale-file hint names a working recovery command when run from runner/', async () => {
  const result = await cli(['status', '--root', '..', '--check']);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /is up to date/);
});
