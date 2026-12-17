/**
 * Slice 1: advance-clock schema fix and SUT interface v2 capability preflight.
 * Unit tests inject fetch into checkCapabilities; CLI tests prove exit 0/1/2
 * and text/JSON formatting end to end.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv2020 } from 'ajv/dist/2020.js';
import addFormatsModule from 'ajv-formats';
import { parse as parseYaml } from 'yaml';
import { checkCapabilities, crossCheckConfig, formatCapabilitiesReport, type CapabilitiesCheckResult } from '../src/capabilities.js';
import type { SutRuntime } from '../src/sut-runtime.js';

const runnerDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(runnerDir, '..');
const schemaPath = path.join(repoRoot, 'schemas', 'sut-capabilities.schema.json');
const opts = (fetchImpl: typeof fetch) => ({ fetchImpl, schemaPath });
const jsonResponse = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const fetchOf = (handler: (url: string, init: RequestInit) => Response | Promise<Response>): typeof fetch =>
  (async (input: string | URL | Request, init?: RequestInit) => handler(String(input), init ?? {})) as typeof fetch;

// ---- advance-clock schema fix --------------------------------------------
test('scenario schema accepts use: advance-clock and rejects an unknown helper', async () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
  (addFormatsModule as unknown as (a: Ajv2020) => void)(ajv);
  const validate = ajv.compile(JSON.parse(await readFile(path.join(repoRoot, 'schemas', 'scenario.schema.json'), 'utf8')) as object);
  const base = parseYaml(await readFile(path.join(repoRoot, 'scenarios', 'hardening', 'jwks', 'token-header-kid-present.yaml'), 'utf8')) as Record<string, unknown>;
  const step = (use: string): unknown => {
    const doc = structuredClone(base) as Record<string, unknown>;
    (doc.steps as Record<string, unknown>[])[0]!.use = use;
    delete (doc.steps as Record<string, unknown>[])[0]!.request;
    return doc;
  };
  assert.equal(validate(step('advance-clock')), true, 'advance-clock must validate');
  assert.equal(validate(step('not-a-helper')), false, 'unknown helper must fail');
});

// ---- checkCapabilities unit behaviour -----------------------------------
test('valid v2 document without --sut-config: OK, exact request, no mismatches', async () => {
  const advertised = { interface_version: 2, capabilities: ['test-clock', 'storage-fault'] };
  const result = await checkCapabilities('http://sut.example/', undefined, opts(fetchOf(async (url, init) => {
    assert.equal(url, 'http://sut.example/conformance/capabilities');
    assert.equal(init.method, 'GET');
    assert.equal((init.headers as Record<string, string>).Accept, 'application/json');
    assert.equal(init.redirect, 'manual');
    return jsonResponse(advertised);
  })));
  assert.deepEqual([result.ok, result.error, result.interfaceVersion], [true, undefined, 2]);
  assert.deepEqual([result.schemaErrors, result.mismatches, result.capabilities], [[], [], ['test-clock', 'storage-fault']]);
});

test('formatting: v2: none, joined list, deterministic FAIL, JSON to stdout', async () => {
  const base: CapabilitiesCheckResult = {
    ok: true, baseUrl: 'http://sut', interfaceVersion: 2, capabilities: [], mismatches: [], schemaErrors: [],
  };
  assert.deepEqual(formatCapabilitiesReport(base, false), { stream: 'stdout', text: 'capabilities: OK (v2: none)' });
  assert.equal(formatCapabilitiesReport({ ...base, capabilities: ['a', 'b'] }, false).text, 'capabilities: OK (v2: a, b)');
  assert.deepEqual(formatCapabilitiesReport({
    ...base, ok: false, error: 'transport failed', schemaErrors: ['schema one'], mismatches: ['mismatch one'],
  }, false), {
    stream: 'stderr', text: 'capabilities: FAIL\n- transport failed\n- schema one\n- mismatch one',
  });
  const failed = await checkCapabilities('http://sut', undefined, opts(fetchOf(async () => jsonResponse({ interface_version: 1, capabilities: [] }))));
  assert.equal(failed.ok, false);
  assert.ok(failed.schemaErrors.some((entry) => entry.includes('interface_version')), 'schema failure, not error');
  const report = formatCapabilitiesReport(failed, true);
  assert.equal(report.stream, 'stdout');
  const json = JSON.parse(report.text) as Record<string, unknown>;
  assert.deepEqual([json.ok, json.interfaceVersion, Object.hasOwn(json, 'error')], [false, 1, false]);
});

test('non-2xx, invalid/non-object JSON and fetch rejection set error; never throw', async () => {
  const cases: Array<[typeof fetch, RegExp, number?]> = [
    [fetchOf(async () => jsonResponse({}, 404)), /404/],
    [fetchOf(async () => new Response('not json', { status: 200 })), /invalid JSON/],
    [fetchOf(async () => new Response('[1,2]', { status: 200 })), /non-object/],
    [(async () => { throw new Error('boom'); }) as typeof fetch, /did not answer/],
    [((_url: unknown, init: RequestInit) => new Promise<Response>((_r, reject) => (init.signal as AbortSignal).addEventListener('abort', () => reject(new Error('abort'))))) as typeof fetch, /did not answer/, 1],
  ];
  for (const [fetchImpl, pattern, timeoutMs] of cases) {
    const result = await checkCapabilities('http://sut', undefined, timeoutMs === undefined
      ? opts(fetchImpl) : { ...opts(fetchImpl), timeoutMs });
    assert.equal(result.ok, false);
    assert.match(result.error ?? '', pattern);
    assert.deepEqual([result.schemaErrors, result.mismatches], [[], []]);
  }
});

// ---- URL normalization & malformed URLs ---------------------------------
test('origin normalization strips trailing slashes, default ports and case', () => {
  const advertised = {
    interface_version: 2, capabilities: ['mtls', 'multi-instance'],
    mtls: { base_url: 'https://SUT.EXAMPLE:443/path' },
    instances: ['http://127.0.0.1:80/', 'http://127.0.0.1:8081/'],
  };
  const sut: SutRuntime = {
    mtls: { baseUrl: 'https://sut.example/', clients: {} },
    instances: { a: 'http://127.0.0.1/', b: 'http://127.0.0.1:8081' },
  };
  assert.deepEqual(crossCheckConfig(advertised as never, advertised.capabilities, sut), []);
});

test('malformed advertised URLs produce schemaErrors, not a throw; interface_version 1 reported', async () => {
  const advertised = {
    interface_version: 2, capabilities: ['mtls', 'multi-instance'],
    mtls: { base_url: 'https://' }, instances: ['https://', 'http://127.0.0.1:8081'],
  };
  const result = await checkCapabilities('http://sut', undefined, opts(fetchOf(async () => jsonResponse(advertised))));
  assert.equal(result.ok, false);
  assert.equal(result.error, undefined);
  assert.ok(result.schemaErrors.some((entry) => entry.includes('mtls.base_url')));
  assert.ok(result.schemaErrors.some((entry) => entry.includes('instances')));
  const v1 = await checkCapabilities('http://sut', undefined, opts(fetchOf(async () => jsonResponse({ interface_version: 1, capabilities: [] }))));
  assert.equal(v1.interfaceVersion, 1);
  assert.ok(v1.schemaErrors.some((entry) => entry.includes('interface_version')));
});

// ---- 9 SUT-backed cross-checks ------------------------------------------
test('each SUT-backed config key requires its advertised capability', () => {
  const cases: Array<[SutRuntime, string]> = [
    [{ mtls: { baseUrl: 'https://sut', clients: {} } }, 'mtls'],
    [{ instances: { a: 'http://a', b: 'http://b' } }, 'multi-instance'],
    [{ restart: { command: '/bin/true' } }, 'restart'],
    [{ mockIdp: { origin: 'http://idp' } }, 'provider-base-url-configurable'],
    [{ stepUpAcrLogin: { acrField: 'acr' } }, 'step-up-acr-login'],
    [{ stepUpProtectedResource: { path: '/protected' } }, 'step-up-protected-resource'],
    [{ rotateSigningKey: { path: '/rotate' } }, 'key-rotation'],
    [{ algAgility: {} }, 'alg-agility'],
    [{ pqDefault: {} }, 'pq-default'],
  ];
  for (const [sut, capability] of cases) {
    const advertised = { interface_version: 2, capabilities: ['test-clock'] };
    const bad = crossCheckConfig(advertised as never, advertised.capabilities, sut);
    assert.ok(bad.some((entry) => entry.includes(capability)), `${capability} required: ${bad.join(' | ')}`);
    const full = {
      interface_version: 2, capabilities: [capability],
      ...(capability === 'multi-instance' ? { instances: ['http://a', 'http://b'] } : {}),
    };
    assert.deepEqual(crossCheckConfig(full as never, full.capabilities, sut), [], `${capability} passes when advertised`);
  }
});

test('runner-only keys ignored; configured instance must be advertised; extra capabilities pass', async () => {
  const advertised = {
    interface_version: 2, capabilities: ['multi-instance'],
    instances: ['http://127.0.0.1:8081', 'http://127.0.0.1:8082'],
  };
  const sut: SutRuntime = {
    instances: { a: 'http://127.0.0.1:8081', b: 'http://127.0.0.1:8083' },
    logoutReceiver: { origin: 'http://127.0.0.1:8099' },
    metrics: { requestsTotal: 'total' },
  };
  const result = await checkCapabilities('http://127.0.0.1:9999', sut, opts(fetchOf(async () => jsonResponse(advertised))));
  assert.equal(result.ok, false);
  assert.deepEqual(result.schemaErrors, []);
  assert.ok(result.mismatches.some((entry) => entry.includes('8083')));
  const pass = await checkCapabilities('http://sut', { logoutReceiver: { origin: 'http://x' } },
    opts(fetchOf(async () => jsonResponse({ interface_version: 2, capabilities: ['test-clock'] }))));
  assert.equal(pass.ok, true, 'SUT may advertise capabilities the run does not use');
});

// ---- CLI black-box -------------------------------------------------------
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

async function capabilitiesServer(body: unknown, status = 200): Promise<{ server: Server; url: string }> {
  const server = createServer((_req, res) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}
const close = async (server: Server): Promise<void> => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
  server.closeAllConnections();
};

test('validation gates are propagated to CLI and schema (compact smoke coverage)', async () => {
  const good = await capabilitiesServer({ interface_version: 2, capabilities: [] });
  try {
    assert.match((await cli(['check-capabilities', '--base-url', good.url])).stdout, /v2: none/);
    assert.equal((await cli(['check-capabilities', '--base-url', good.url, '--json'])).code, 0);
    assert.equal((await cli(['check-capabilities'])).code, 2);
  } finally { await close(good.server); }
  const bad = await capabilitiesServer({ interface_version: 1, capabilities: [] });
  try {
    assert.match((await cli(['check-capabilities', '--base-url', bad.url])).stderr, /capabilities: FAIL/);
    assert.equal((await cli(['check-capabilities', '--base-url', bad.url, '--json'])).code, 1);
    const run = await cli(['run', '--base-url', bad.url, '--scenarios', path.join(repoRoot, 'scenarios'), '--check-capabilities']);
    assert.equal(run.code, 1);
    assert.doesNotMatch(run.stdout, /executed=/);
  } finally { await close(bad.server); }
});

test('CLI check-capabilities: malformed config exits 2; matching/mismatching config 0/1', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'caps-config-'));
  const [badFile, matching, mismatching] = ['unknown.yaml', 'matching.yaml', 'mismatching.yaml'].map((name) => path.join(dir, name)) as [string, string, string];
  await Promise.all([
    writeFile(badFile, 'unknownKey: true\n', 'utf8'),
    writeFile(matching, 'restart: { command: /bin/true }\n', 'utf8'),
    writeFile(mismatching, 'mtls: { baseUrl: https://sut.example, clients: {} }\n', 'utf8'),
  ]);
  const good = await capabilitiesServer({ interface_version: 2, capabilities: ['restart'] });
  try {
    assert.equal((await cli(['check-capabilities', '--base-url', good.url, '--sut-config', badFile])).code, 2);
    assert.equal((await cli(['check-capabilities', '--base-url', good.url, '--sut-config', matching])).code, 0);
    const fail = await cli(['check-capabilities', '--base-url', good.url, '--sut-config', mismatching]);
    assert.equal(fail.code, 1);
    assert.match(fail.stderr, /mtls/);
  } finally { await close(good.server); }
});

test('CLI run --check-capabilities: silent on pass', async () => {
  const good = await capabilitiesServer({ interface_version: 2, capabilities: [] });
  try {
    const result = await cli(['run', '--base-url', good.url, '--scenarios', path.join(repoRoot, 'scenarios'), '--only', 'DOES-NOT-EXIST', '--check-capabilities']);
    assert.equal(result.code, 1, 'no stable scenario executed');
    assert.doesNotMatch(result.stdout, /capabilities: OK/);
    assert.match(result.stdout, /executed=/);
  } finally { await close(good.server); }
});
