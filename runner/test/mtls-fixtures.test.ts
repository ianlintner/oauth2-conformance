/**
 * Guards for the synthetic RFC 8705 fixtures. The seed advertises only a
 * public test CA; private keys are regenerated at run time into a throwaway
 * directory by examples/mtls/generate.py and are never part of the contract.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const seed = readFileSync(path.join(repoRoot, 'examples', 'seed.yaml'), 'utf8');

test('seed exposes client-mtls and a public test CA, but no private key', () => {
  assert.match(seed, /client_id: client-mtls/);
  assert.match(seed, /token_endpoint_auth_method: tls_client_auth/);
  assert.match(seed, /tls_client_auth_subject_dn: "CN=client-mtls,O=oauth2-conformance"/);
  assert.match(seed, /tls_client_certificate_bound_access_tokens: true/);
  assert.doesNotMatch(seed, /PRIVATE KEY/);
  const ca = seed.match(/mtls:\n  client_ca: \|\n((?:    .*\n)+)/)?.[1];
  assert.ok(ca, 'seed has a literal mtls.client_ca block');
  assert.match(ca, /BEGIN CERTIFICATE/);
});

test('generator reproduces the seeded CA and the three named client certificates', { skip: process.platform !== 'linux' }, () => {
  const out = mkdtempSync(path.join(os.tmpdir(), 'oauth2-conformance-mtls-'));
  try {
    execFileSync('python3', [
      path.join(repoRoot, 'examples', 'mtls', 'generate.py'),
      '--out', out,
      '--seed', path.join(repoRoot, 'examples', 'seed.yaml'),
    ], { stdio: 'pipe' });

    const config = readFileSync(path.join(out, 'sut-config.yaml'), 'utf8');
    assert.match(config, /baseUrl: https:\/\//);
    assert.match(config, /caFile: ca.pem/);
    for (const name of ['client-cert-a', 'client-cert-b', 'client-cert-wrong-dn']) {
      assert.match(config, new RegExp(`${name}:\\n      certFile: ${name}\\.pem\\n      keyFile: ${name}\\.key\\.pem`));
    }
    assert.doesNotMatch(config, /PRIVATE KEY/);

    const subject = (name: string) => execFileSync('openssl', ['x509', '-in', path.join(out, `${name}.pem`), '-noout', '-subject', '-nameopt', 'RFC2253'], { encoding: 'utf8' });
    assert.match(subject('client-cert-a'), /CN=client-mtls,O=oauth2-conformance/);
    assert.match(subject('client-cert-b'), /CN=client-mtls-b,O=oauth2-conformance/);
    assert.match(subject('client-cert-wrong-dn'), /CN=client-mtls-wrong-dn,O=oauth2-conformance/);
    execFileSync('openssl', ['verify', '-CAfile', path.join(out, 'ca.pem'), path.join(out, 'client-cert-a.pem'), path.join(out, 'client-cert-b.pem'), path.join(out, 'client-cert-wrong-dn.pem')], { stdio: 'pipe' });
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});
