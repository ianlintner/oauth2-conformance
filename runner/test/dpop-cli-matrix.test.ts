/**
 * Black-box CLI matrix for dpop-proof helper negative controls against a
 * strict mock SUT. Covers proof-verification primitives behind the RFC 9449
 * gaps (htu/ath/jkt/token_type/nonce, plus key/alg/tamper controls): no
 * scenario promotion, no coverage bump, no claim that these temporary CLI
 * cases satisfy the profile. REQUIREMENT_MAP documents the draft stand-ins.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadScenarios } from '../src/loader.js';
import { runScenarios } from '../src/runner.js';

const runnerDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(runnerDir, '..');
const HTU = 'http://localhost:8080/oauth/token';
const TOKEN = 'dpop-access-token-value';
const REQUIREMENT_MAP: Record<string, { requirement: string; draft: string }> = {
  'rfc9449.positive': { requirement: 'RFC9449-5-token-type-dpop', draft: 'token-type-dpop.yaml' },
  'rfc9449.htu-query': { requirement: 'RFC9449-4.2-htu-query-rejected', draft: 'htu-query-ignored.yaml' },
  'rfc9449.ath-mismatch': { requirement: 'RFC9449-7.1-ath-mismatch-rejected', draft: 'ath-mismatch.yaml' },
  'rfc9449.ath-missing': { requirement: 'RFC9449-7.1-ath-required', draft: 'ath-required.yaml' },
  'rfc9449.cnf-jkt': { requirement: 'RFC9449-6.1-cnf-jkt-binding', draft: 'cnf-jkt-binding.yaml' },
  'rfc9449.wrong-key-rejected': { requirement: 'RFC9449-7.2-wrong-key-rejected', draft: 'wrong-key.yaml' },
  'rfc9449.nonce-retry': { requirement: 'RFC9449-8-nonce-retry-succeeds', draft: 'nonce-retry.yaml' },
  'rfc9449.nonce-forged': { requirement: 'RFC9449-8-forged-nonce-use-dpop-nonce', draft: 'forged-nonce.yaml' },
  'rfc9449.stale-nonce': { requirement: 'RFC9449-9-stale-nonce-use-dpop-nonce', draft: 'stale-nonce.yaml' },
};

function cli(args: string[]): Promise<{ code: number | null; text: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { cwd: runnerDir });
    let text = '';
    child.stdout.on('data', (c: Buffer) => (text += c.toString()));
    child.stderr.on('data', (c: Buffer) => (text += c.toString()));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, text }));
  });
}

interface Case {
  id: string;
  requirements: string[];
  proof?: Record<string, unknown>;
  steps?: string[];
  errorStep?: string;
  preamble?: string[];
  query?: string;
  header?: string;
  status?: number;
  json?: string;
  captures?: string;
}

function yamlCase(c: Case): string {
  const proof = { htm: 'POST', htu: HTU, ath_token: TOKEN, ...c.proof };
  const lines = [
    `id: ${c.id}`,
    `requirements: [${c.requirements.join(', ')}]`,
    'profile: sender-constrained', 'status: stable', 'steps:',
  ];
  for (const step of c.preamble ?? []) lines.push(`  - ${step}`);
  lines.push(
    `  - {id: proof, use: dpop-proof, with: ${JSON.stringify(proof)}, expect: {status: 200}, capture: {proof_value: body.proof, jkt: body.jkt}}`,
    `  - {id: token, request: {method: POST, path: /oauth/token${c.query === undefined ? '' : `?${c.query}`}, headers: {dpop: "${c.header ?? '{{proof_value}}'}"}, form: {grant_type: client_credentials}}, expect: {status: ${c.status ?? 200}${c.json ?? ', json: {token_type: DPoP}'}}, capture: {${c.captures ?? 'at: body.access_token'}}}`,
  );
  if (c.errorStep) lines.push(`  - ${c.errorStep}`);
  for (const step of c.steps ?? []) lines.push(`  - ${step}`);
  lines.push('');
  return lines.join('\n');
}

async function scenarioDir(c: Case): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'dpop-cli-'));
  await mkdir(path.join(dir, 'scenarios'), { recursive: true });
  await writeFile(path.join(dir, 'scenarios', 'a.yaml'), yamlCase(c));
  return path.join(dir, 'scenarios');
}

interface SutState {
  nonceRequired: boolean;
  nonce: string;
  clock: number;
  jkt: string | undefined;
  reason: string | undefined;
  error: string | undefined;
  nonceHeader: string | undefined;
}

function decode(token: string): { header: Record<string, unknown>; payload: Record<string, unknown>; sig: string } {
  const [h, pl, sig = ''] = token.split('.');
  return {
    header: JSON.parse(Buffer.from(h!, 'base64url').toString('utf8')) as Record<string, unknown>,
    payload: JSON.parse(Buffer.from(pl!, 'base64url').toString('utf8')) as Record<string, unknown>,
    sig,
  };
}

function thumb(jwk: Record<string, unknown>): string {
  const canon = jwk.kty === 'RSA'
    ? { e: jwk.e, kty: jwk.kty, n: jwk.n }
    : { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
  return createHash('sha256').update(JSON.stringify(canon)).digest('base64url');
}

function verifyProof(proof: string, state: SutState, htu: string): { ok: boolean; reason: string; jkt?: string } {
  const { header, payload, sig } = decode(proof);
  const jwk = header.jwk as Record<string, unknown> | undefined;
  if (header.typ !== 'dpop+jwt') return { ok: false, reason: 'typ' };
  if (jwk === undefined || Object.hasOwn(jwk, 'd')) return { ok: false, reason: 'jwk' };
  if (!['ES256', 'ES384', 'RS256'].includes(String(header.alg))) return { ok: false, reason: 'alg' };
  const key = createPublicKey({ key: jwk as never, format: 'jwk' });
  const parts = proof.split('.');
  const opts = header.alg === 'RS256' ? { key } : { key, dsaEncoding: 'ieee-p1363' as const };
  const hash = header.alg === 'ES384' ? 'sha384' : 'sha256';
  if (!verify(hash, Buffer.from(`${parts[0]}.${parts[1]}`), opts, Buffer.from(sig, 'base64url'))) return { ok: false, reason: 'bad_sig' };
  const jkt = thumb(jwk);
  if (payload.htm !== 'POST') return { ok: false, reason: 'htm' };
  if (payload.htu !== htu) return { ok: false, reason: 'htu' };
  if (typeof payload.iat !== 'number' || Math.abs(Date.now() / 1000 - payload.iat - state.clock) > 300) return { ok: false, reason: 'stale' };
  if (payload.jti === undefined) return { ok: false, reason: 'jti' };
  if (payload.ath !== createHash('sha256').update(TOKEN).digest('base64url')) return { ok: false, reason: 'ath' };
  // RFC 9449 §8: required nonce must be present/current; no grace mode here.
  if (state.nonceRequired && typeof payload.nonce !== 'string') return { ok: false, reason: 'nonce' };
  if (state.nonceRequired && payload.nonce !== state.nonce) return { ok: false, reason: 'nonce' };
  if (!state.nonceRequired && payload.nonce !== undefined) return { ok: false, reason: 'unexpected_nonce' };
  return { ok: true, reason: 'ok', jkt };
}

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

function mockSut(): Promise<{ server: Server; url: string; state: SutState }> {
  const state: SutState = { nonceRequired: false, nonce: 'initial-nonce', clock: 0, jkt: undefined, reason: undefined, error: undefined, nonceHeader: undefined };
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const raw = Buffer.concat(chunks).toString('utf8');
      if (url.pathname === '/conformance/dpop-nonce' && req.method === 'POST') {
        const body = JSON.parse(raw || '{}') as { required?: boolean };
        state.nonceRequired = body.required === true;
        state.nonce = `nonce-${Date.now()}`;
        return send(res, 200, { required: state.nonceRequired }, { 'dpop-nonce': state.nonce });
      }
      if (url.pathname === '/conformance/clock' && req.method === 'POST') {
        state.clock = (JSON.parse(raw || '{}') as { advance_seconds?: number }).advance_seconds ?? 0;
        return send(res, 204, {});
      }
      if (url.pathname === '/oauth/introspect') {
        if (state.jkt === undefined) return send(res, 200, { active: false });
        return send(res, 200, { active: true, token_type: 'DPoP', cnf: { jkt: state.jkt } });
      }
      if (url.pathname !== '/oauth/token') return send(res, 404, { error: 'not_found' });
      const result = verifyProof(String(req.headers.dpop ?? ''), state, `${HTU}${url.search}`);
      if (!result.ok) {
        state.reason = result.reason;
        const nonceFailure = result.reason === 'nonce' || result.reason === 'unexpected_nonce' || result.reason === 'stale';
        state.error = nonceFailure ? 'use_dpop_nonce' : 'invalid_dpop_proof';
        state.nonceHeader = nonceFailure ? state.nonce : undefined;
        return send(res, 400, { error: state.error },
          nonceFailure ? { 'dpop-nonce': state.nonce } : {});
      }
      state.jkt = result.jkt === undefined ? '' : result.jkt;
      state.error = undefined;
      state.nonceHeader = undefined;
      return send(res, 200, { access_token: TOKEN, token_type: 'DPoP', expires_in: 3600 }, { 'dpop-nonce': state.nonce });
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () =>
    resolve({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, state })));
}

interface RunExpectation { code: number; reason?: string; error?: string; nonceHeader?: boolean }
async function runCase(c: Case, expected: number | RunExpectation): Promise<void> {
  const { server, url, state } = await mockSut();
  const exp = typeof expected === 'number' ? { code: expected } : expected;
  try {
    const result = await cli(['run', '--base-url', url, '--scenarios', await scenarioDir(c)]);
    assert.equal(result.code, exp.code, `${c.id}: ${result.text}`);
    assert.match(result.text, new RegExp(`${exp.code === 0 ? 'PASS' : 'FAIL'} ${c.id}`), result.text);
    if (exp.reason !== undefined) assert.equal(state.reason, exp.reason, `${c.id}: ${result.text}`);
    if (exp.error !== undefined) assert.equal(state.error, exp.error, `${c.id}: ${result.text}`);
    if (exp.nonceHeader !== undefined) assert.equal(state.nonceHeader !== undefined && state.nonceHeader !== '', exp.nonceHeader, `${c.id}: non-empty DPoP-Nonce`);
    assert.doesNotMatch(result.text, /-----BEGIN (RSA |EC )?PRIVATE KEY-----|\"d\":/);
  } finally {
    server.close();
  }
}

const INTROSPECT = '{id: introspect, request: {method: POST, path: /oauth/introspect, form: {token: "{{at}}"}}, expect: {status: 200, json: {active: true, token_type: DPoP, cnf: {jkt: "{{jkt}}"}}}}';
const ERROR_STEP = '{id: error-contract, request: {method: POST, path: /oauth/token, headers: {dpop: "{{proof_value}}"}, form: {grant_type: client_credentials}}, expect: {status: 400, json: {error: use_dpop_nonce}, headers: {"dpop-nonce": {$nonempty: true}}}}';

test('matrix IDs map to real requirement IDs and existing draft scenarios (read-only)', async () => {
  const reqText = await readFile(path.join(repoRoot, 'requirements', 'rfc9449-sender-constrained.yaml'), 'utf8');
  for (const [id, { requirement, draft }] of Object.entries(REQUIREMENT_MAP)) {
    assert.match(reqText, new RegExp(`^- id: ${requirement.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'm'), `${id}: unknown requirement`);
    const scenarioText = await readFile(path.join(repoRoot, 'scenarios', 'sender-constrained', 'dpop', draft), 'utf8');
    assert.match(scenarioText, new RegExp(`requirements: \\["?${requirement.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"?\\]`), `${draft}: requirement mismatch`);
    // C-V1-PROMOTE-A/7: promoted after a live dual-SUT pass; all other draft stand-ins stay draft.
    const promoted = new Set(['rfc9449.positive', 'rfc9449.htu-query', 'rfc9449.cnf-jkt', 'rfc9449.nonce-retry']);
    const expected = promoted.has(id) ? 'stable' : 'draft';
    assert.match(scenarioText, new RegExp(`^status: ${expected}$`, 'm'), `${draft}: expected ${expected}`);
  }
});

test('issuance-only DPoP steps require a nonempty string access_token', async () => {
  const scenarios = await loadScenarios(path.join(repoRoot, 'scenarios', 'sender-constrained', 'dpop'));
  for (const [name, id] of [['htu-query-ignored', 'token'], ['htu-query-ignored', 'query-token'], ['nonce-retry', 'retry']]) {
    const scenario = scenarios.find((s) => s.id === `sender-constrained.dpop.${name}`);
    const step = scenario?.steps.find((st) => st.id === id);
    assert.ok(scenario && step?.request);
    // Isolate the real expectation and captures from proof generation and nonce setup.
    const probe = { ...scenario, steps: [{ ...step, request: { ...step.request, headers: {} } }] };
    for (const access_token of [TOKEN, '', {}, { a: 1 }, ['x'], true, 123, null, undefined]) {
      const fetchImpl = async () => Response.json({ token_type: 'DPoP', access_token });
      const report = await runScenarios([probe], { baseUrl: 'http://sut.invalid', implementation: 'probe', contract: 'test', fetchImpl });
      assert.equal(report.results[0]?.outcome, access_token === TOKEN ? 'pass' : 'fail', `${name}.${id}: ${JSON.stringify(access_token)}`);
    }
  }
});

test('helper positive control: DPoP token_type, ath, jkt binding, introspection cnf.jkt', async () => {
  await runCase({ id: 'rfc9449.positive', requirements: ['RFC9449-5-token-type-dpop'], steps: [INTROSPECT], captures: 'at: body.access_token, nonce: header.dpop-nonce' }, 0);
});

test('helper htu query strip primitive: mismatched htu rejected (stands in for draft htu-query-ignored)', async () => {
  await runCase({ id: 'rfc9449.htu-query', requirements: ['RFC9449-4.2-htu-query-rejected'], query: 'probe=1' }, { code: 1, reason: 'htu' });
});

test('helper ath primitives: mismatch and missing are rejected', async () => {
  await runCase({ id: 'rfc9449.ath-mismatch', requirements: ['RFC9449-7.1-ath-mismatch-rejected'], proof: { ath: 'Zm9yZ2Vk' } }, { code: 1, reason: 'ath' });
  await runCase({ id: 'rfc9449.ath-missing', requirements: ['RFC9449-7.1-ath-required'], proof: { ath_token: 'Zm9yZ2Vk' } }, { code: 1, reason: 'ath' });
});

test('helper cnf.jkt binding and DPoP introspection token_type primitives', async () => {
  await runCase({ id: 'rfc9449.cnf-jkt', requirements: ['RFC9449-6.1-cnf-jkt-binding', 'RFC9449-6.2-introspection-token-type-dpop'], steps: [INTROSPECT] }, 0);
  await runCase({ id: 'rfc9449.cnf-wrong', requirements: ['RFC9449-6.1-cnf-jkt-binding'], steps: [INTROSPECT.replace('{{jkt}}', 'other-key')] }, 1);
});

test('helper wrong-key primitive: a second key has a different jkt and cannot redeem the token', async () => {
  const wrong = '{id: wrong-key, use: dpop-proof, with: {htm: POST, htu: "' + HTU + '", ath_token: "' + TOKEN + '", key: other}, expect: {status: 200}, capture: {proof2: body.proof, jkt2: body.jkt}}';
  await runCase({
    id: 'rfc9449.wrong-key-rejected', requirements: ['RFC9449-7.2-wrong-key-rejected'],
    steps: [wrong, INTROSPECT.replace('{{jkt}}', '{{jkt2}}')],
  }, 1);
});

test('helper nonce primitives: required mode, retry, missing/forged nonce use_dpop_nonce with a fresh DPoP-Nonce', async () => {
  const mode = '{id: nonce-mode, use: dpop-nonce-mode, with: {required: true}, expect: {status: 200}, capture: {nonce: header.dpop-nonce}}';
  await runCase({
    id: 'rfc9449.nonce-retry', requirements: ['RFC9449-8-nonce-retry-succeeds', 'RFC9449-8-nonce-response-header'],
    proof: { nonce: '{{nonce}}' }, preamble: [mode],
    captures: 'at: body.access_token, retryNonce: header.dpop-nonce',
  }, 0);
  await runCase({
    id: 'rfc9449.nonce-forged', requirements: ['RFC9449-8-forged-nonce-use-dpop-nonce'],
    proof: { nonce: 'forged-nonce' }, preamble: [mode], errorStep: ERROR_STEP,
  }, { code: 1, reason: 'nonce', error: 'use_dpop_nonce', nonceHeader: true });
  await runCase({
    id: 'rfc9449.nonce-missing', requirements: ['RFC9449-8-use-dpop-nonce-error'],
    preamble: [mode], errorStep: ERROR_STEP,
  }, { code: 1, reason: 'nonce', error: 'use_dpop_nonce', nonceHeader: true });
});

test('helper stale-nonce primitive: advance-clock makes a replayed proof yield use_dpop_nonce + DPoP-Nonce', async () => {
  const clock = '{id: advance, use: advance-clock, with: {seconds: 7200, clockPath: /conformance/clock}, expect: {status: 204}}';
  await runCase({
    id: 'rfc9449.stale-nonce', requirements: ['RFC9449-9-stale-nonce-use-dpop-nonce'],
    preamble: [clock], errorStep: ERROR_STEP,
  }, { code: 1, reason: 'stale', error: 'use_dpop_nonce', nonceHeader: true });
});

test('single-mutation header negatives: alg_none, hs256_with_pub, missing_jwk, bad_sig', async () => {
  for (const [proof, reason, id] of [
    [{ tamper: 'alg_none' }, 'alg', 'alg-none'],
    [{ tamper: 'hs256_with_pub' }, 'alg', 'hs256-with-pub'],
    [{ tamper: 'missing_jwk' }, 'jwk', 'missing-jwk'],
    [{ tamper: 'bad_sig' }, 'bad_sig', 'bad-sig'],
  ] as [Record<string, unknown>, string, string][]) {
    await runCase({ id: `rfc9449.${id}`, requirements: ['RFC9449-5-token-type-dpop'], proof, status: 400, json: ', json: {error: invalid_dpop_proof}' }, { code: 1, reason });
  }
});

test('ES384 and RS256 proofs verify against the strict SUT', async () => {
  for (const alg of ['ES384', 'RS256']) {
    await runCase({ id: `rfc9449.${alg.toLowerCase()}`, requirements: ['RFC9449-5-token-type-dpop'], proof: { alg } }, 0);
  }
});
