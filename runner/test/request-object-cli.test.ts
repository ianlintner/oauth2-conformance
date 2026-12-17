/**
 * Black-box CLI self-test for `use: request-object` against a strict RFC 8725
 * §3.10 mock SUT: embedded jwk headers are rejected, signatures are verified
 * against the registered public JWK keyed by header.kid. Keys come from
 * examples/client-keys/generate.py and --sut-config clientKeys.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createPublicKey, verify } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';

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

async function fixtures(): Promise<{ config: string; registered: Map<string, ReturnType<typeof createPublicKey>> }> {
  const dir = await mkdtemp(path.join(tmpdir(), 'jar-keys-'));
  execFileSync('python3', [path.join(repoRoot, 'examples', 'client-keys', 'generate.py'), '--out', dir, '--seed', path.join(repoRoot, 'examples', 'seed.yaml')], { stdio: 'pipe' });
  const seed = YAML.parse(await readFile(path.join(repoRoot, 'examples', 'seed.yaml'), 'utf8')) as { clients: { jwks?: { keys: Record<string, string>[] } }[] };
  const registered = new Map<string, ReturnType<typeof createPublicKey>>();
  for (const client of seed.clients) {
    for (const entry of client.jwks?.keys ?? []) {
      if (entry.kid === 'client-assertion') {
        const jwk = { kty: String(entry.kty), crv: String(entry.crv), x: String(entry.x), y: String(entry.y) };
        registered.set(entry.kid, createPublicKey({ key: jwk, format: 'jwk' }));
      }
    }
  }
  return { config: path.join(dir, 'sut-config.yaml'), registered };
}

async function scenarioDir(withArgs: Record<string, unknown>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'jar-'));
  await mkdir(path.join(dir, 'scenarios'), { recursive: true });
  await writeFile(
    path.join(dir, 'scenarios', 'a.yaml'),
    [
      'id: selftest.jwt-request-object',
      'requirements: [RFC9101-4-request-object]',
      'profile: extended-grants',
      'status: stable',
      'steps:',
      '  - id: sign',
      '    use: request-object',
      `    with: ${JSON.stringify({ client_id: 'client-jwt', aud: 'http://127.0.0.1:1/authorize', kid: 'client-assertion', require_configured: true, ...withArgs })}`,
      '    capture: { request: body.request }',
      '  - id: authorize',
      '    request:',
      '      method: GET',
      '      path: /authorize',
      '      query:',
      '        request: "{{request}}"',
      '    expect: { status: 200, json: { consent: true } }',
      '',
    ].join('\n'),
  );
  return path.join(dir, 'scenarios');
}

function strictServer(registered: Map<string, ReturnType<typeof createPublicKey>>): Promise<{ server: Server; url: string }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const url = new URL(req.url ?? '/', 'http://localhost');
        const request = url.searchParams.get('request') ?? '';
        const [h, pl, sig] = request.split('.');
        let ok = false;
        try {
          const header = JSON.parse(Buffer.from(h!, 'base64url').toString()) as Record<string, unknown>;
          const payload = JSON.parse(Buffer.from(pl!, 'base64url').toString()) as Record<string, unknown>;
          if (header.jwk !== undefined) throw new Error('untrusted header jwk');
          if (header.typ !== 'oauth-authz-req+jwt') throw new Error('wrong typ');
          const key = registered.get(String(header.kid));
          if (key === undefined) throw new Error('unregistered kid');
          ok = verify('sha256', Buffer.from(`${h}.${pl}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig!, 'base64url'));
          ok = ok && payload.iss === 'client-jwt' && payload.sub === 'client-jwt' && payload.client_id === 'client-jwt'
            && typeof payload.exp === 'number' && typeof payload.iat === 'number' && payload.exp > payload.iat
            && payload.aud === 'http://127.0.0.1:1/authorize' && payload.jti !== undefined;
        } catch {
          ok = false;
        }
        res.writeHead(ok ? 200 : 400, { 'content-type': 'application/json' });
        res.end(JSON.stringify(ok ? { consent: true } : { error: 'invalid_request_object' }));
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }));
  });
}

async function runCase(withArgs: Record<string, unknown>, code: number, label: string): Promise<void> {
  const { config, registered } = await fixtures();
  const { server, url } = await strictServer(registered);
  try {
    const result = await cli(['run', '--base-url', url, '--scenarios', (await scenarioDir(withArgs)), '--sut-config', config]);
    assert.equal(result.code, code, `${label}: ${result.stdout}${result.stderr}`);
    assert.match(result.stdout + result.stderr, code === 0 ? /PASS selftest\.jwt-request-object/ : /FAIL selftest\.jwt-request-object|configured client key/);
    assert.doesNotMatch(result.stdout + result.stderr, /-----BEGIN (RSA |EC )?PRIVATE KEY-----|"d":/);
  } finally {
    server.close();
  }
}

test('CLI exits 0 for a registered-key request object verified by the strict SUT', async () => {
  await runCase({}, 0, 'positive control');
});

test('strict SUT rejects a request object with an embedded jwk header', async () => {
  await runCase({ embed_jwk: true }, 1, 'header key injection');
});

test('single-mutation negatives: bad_sig, alg_none, wrong_sig_length, expired exp', async () => {
  for (const [args, label] of [
    [{ tamper: 'bad_sig' }, 'bad signature'],
    [{ tamper: 'alg_none' }, 'alg none'],
    [{ tamper: 'wrong_sig_length' }, 'wrong signature length'],
    [{ exp: -60 }, 'expired exp'],
  ] as [Record<string, unknown>, string][]) {
    await runCase(args, 1, label);
  }
});

test('with.exp: 0 is rejected by the strict SUT because exp === iat', async () => {
  await runCase({ exp: 0 }, 1, 'exp equals iat');
});

test('require_configured fails closed without --sut-config clientKeys', async () => {
  const { registered } = await fixtures();
  const { server, url } = await strictServer(registered);
  try {
    const result = await cli(['run', '--base-url', url, '--scenarios', (await scenarioDir({}))]);
    assert.equal(result.code, 1, result.stdout + result.stderr);
    assert.match(result.stdout + result.stderr, /configured client key|step threw/);
  } finally {
    server.close();
  }
});

test('alg/kty mismatch negatives fail closed at the strict SUT', async () => {
  for (const args of [{ alg: 'ES256', key_kty: 'RSA' }, { alg: 'ML-DSA-65', key_kty: 'RSA' }]) {
    await runCase(args, 1, JSON.stringify(args));
  }
});

test('AKP with a non-ML-DSA alg fails closed before any signing', async () => {
  const { config } = await fixtures();
  const result = await cli(['run', '--base-url', 'http://127.0.0.1:1', '--scenarios', (await scenarioDir({ key_kty: 'AKP', alg: 'ES256', tamper: 'alg_none' })), '--sut-config', config]);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.match(result.stdout + result.stderr, /with\.alg for key_kty AKP must be one of|step threw/);
});
