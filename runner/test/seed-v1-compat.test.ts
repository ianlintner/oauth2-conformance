/**
 * C-V1-SEED/1: canonical sut-config examples and seed v1 versioning.
 *
 * Every shipped --sut-config example must parse with the real parser (mTLS
 * fixtures are generated in a throwaway temp dir, never committed), and the
 * seed schema accepts seed_version 1 or its absence but rejects version 2 and
 * a non-integer value.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv2020 } from 'ajv/dist/2020.js';
import addFormatsModule from 'ajv-formats';
import { parse as parseYaml } from 'yaml';
import { parseSutConfig } from '../src/sut-runtime.js';
import { loadConfiguredClientKey, preloadClientKeys } from '../src/signing-key.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

async function seedValidator(): Promise<(data: unknown) => boolean> {
  const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
  (addFormatsModule as unknown as (a: Ajv2020) => void)(ajv);
  return ajv.compile(JSON.parse(await readFile(path.join(repoRoot, 'schemas', 'seed.schema.json'), 'utf8')) as object);
}

/** Generate the documented throwaway fixtures in the test's own temp dir. */
async function mtlsFixtures(dir: string): Promise<void> {
  execFileSync('python3', [
    path.join(repoRoot, 'examples', 'mtls', 'generate.py'),
    '--out', dir,
    '--seed', path.join(repoRoot, 'examples', 'seed.yaml'),
  ], { stdio: 'pipe' });
}

/** Generate the documented throwaway client-keys fixtures in the test's temp dir. */
async function clientKeysFixtures(dir: string): Promise<void> {
  execFileSync('python3', [
    path.join(repoRoot, 'examples', 'client-keys', 'generate.py'),
    '--out', dir,
    '--seed', path.join(repoRoot, 'examples', 'seed.yaml'),
  ], { stdio: 'pipe' });
}

test('every canonical sut-config example parses with parseSutConfig', async () => {
  const examples = path.join(repoRoot, 'examples', 'sut-config');
  const files = await readdir(examples);
  const yamlFiles = files.filter((name) => name.endsWith('.yaml')).sort();
  assert.deepEqual(yamlFiles, ['canonical.yaml', 'client-keys.yaml', 'metrics.yaml', 'mock-idp.yaml', 'mtls.yaml']);

  // Relative PEM paths in the examples resolve against the config's directory;
  // stage the YAML alongside throwaway fixtures so no private key is committed.
  // Prefer the harness scratch area when provided, otherwise the OS temp dir.
  const scratch = process.env.TMPDIR ?? tmpdir();
  const dir = await mkdtemp(path.join(scratch, 'sut-config-'));
  await mtlsFixtures(dir);
  await clientKeysFixtures(dir);
  for (const name of yamlFiles) {
    await writeFile(path.join(dir, name), await readFile(path.join(examples, name), 'utf8'));
  }
  for (const name of yamlFiles) {
    const runtime = await parseSutConfig(await readFile(path.join(dir, name), 'utf8'), dir);
    assert.ok(typeof runtime === 'object' && runtime !== null, `${name} parsed`);
  }
  // client-keys.yaml must actually preload the registered client-jwt private
  // half: the loaded public JWK matches examples/seed.yaml's client-jwt entry
  // (same (x, y)), and the run-wide store round-trips it without secret fields.
  const clientKeysRuntime = await parseSutConfig(await readFile(path.join(dir, 'client-keys.yaml'), 'utf8'), dir);
  const jwt = clientKeysRuntime.clientKeys?.['client-assertion'];
  assert.ok(jwt, 'client-keys.yaml preloads the client-assertion key');
  assert.equal(jwt.publicJwk.x, '235TEyO39f-aig8_I2QIY51b_vwt7lDkh7ixt0gARYk');
  assert.equal(jwt.publicJwk.y, 'WuXdBidtpk-nPjvyzDqQabe7t70DxNBMqdwuAkMLDes');
  assert.ok(clientKeysRuntime.clientKeys?.['client-assertion-rsa']?.publicJwk.kty === 'RSA', 'client-assertion-rsa loads as RSA');
  const store = new Map<string, string>();
  preloadClientKeys(store, clientKeysRuntime.clientKeys);
  assert.deepEqual(loadConfiguredClientKey(store, 'client-assertion')?.publicJwk, jwt.publicJwk);
  const canonical = await parseSutConfig(await readFile(path.join(dir, 'canonical.yaml'), 'utf8'), dir);
  assert.ok(canonical.metrics, 'canonical.yaml includes metrics');
  assert.ok(canonical.mockIdp, 'canonical.yaml includes mockIdp');
  assert.ok(canonical.mtls?.clients['client-cert-a'], 'canonical.yaml includes the client-cert-a certificate');
  assert.ok(canonical.mtls?.clients['client-cert-b'], 'canonical.yaml includes the client-cert-b certificate');
  assert.ok(canonical.mtls?.clients['client-cert-wrong-dn'], 'canonical.yaml includes the client-cert-wrong-dn certificate');
  assert.match(canonical.mtls?.ca ?? '', /BEGIN CERTIFICATE/, 'canonical.yaml includes the server CA');

  const multi = await readFile(path.join(repoRoot, 'examples', 'sut-config.multi-instance.yaml'), 'utf8');
  const multiDir = await mkdtemp(path.join(process.env.TMPDIR ?? tmpdir(), 'sut-config-multi-'));
  await writeFile(path.join(multiDir, 'restart.sh'), '#!/bin/sh\nexit 0\n');
  const multiRuntime = await parseSutConfig(multi, multiDir);
  assert.ok(multiRuntime.instances?.a && multiRuntime.instances.b, 'legacy multi-instance example still parses');
});

test('seed schema accepts seed_version 1 or absent; rejects 2, strings and unknown top-level keys', async () => {
  const valid = await seedValidator();
  const seed = parseYaml(await readFile(path.join(repoRoot, 'examples', 'seed.yaml'), 'utf8')) as Record<string, unknown>;
  assert.equal(valid(seed), true, 'canonical seed.yaml validates');
  assert.equal(seed.seed_version, 1, 'canonical seed.yaml declares seed_version: 1');

  const without: Record<string, unknown> = { ...seed };
  delete without.seed_version;
  assert.equal(valid(without), true, 'absent seed_version still validates');

  assert.equal(valid({ ...seed, seed_version: 2 }), false, 'a higher version is rejected');
  assert.equal(valid({ ...seed, seed_version: '1' }), false, 'a string version is rejected');
  assert.equal(valid({ ...seed, seed_version: 1.5 }), false, 'a fractional version is rejected');
  assert.equal(valid({ ...seed, future_section: {} }), false, 'contract schema stays strict');

  for (const name of ['seed-logout.yaml', 'seed-alg-agility.yaml']) {
    const overlay = parseYaml(await readFile(path.join(repoRoot, 'examples', name), 'utf8')) as Record<string, unknown>;
    assert.equal(valid(overlay), true, `${name} validates`);
    assert.equal(overlay.seed_version, 1, `${name} declares seed_version: 1`);
  }
});
