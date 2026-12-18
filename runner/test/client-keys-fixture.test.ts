/**
 * C-V1-RUNNER/2: registered client signing-key fixtures + the `clientKeys` loader.
 * Covers generation determinism/parity/mode-0600, PEM+JWK loading, secret-field
 * leakage, fail-closed negatives, and production client-assertion/JAR signing.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createPrivateKey, createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseSutConfig } from '../src/sut-runtime.js';
import { clientAssertion } from '../src/client-assertion.js';
import { requestObject } from '../src/request-object.js';
import { defaultAlgForKey, isAlgCompatibleWithKey, loadConfiguredClientKey, loadRsaSigningKey, preloadClientKeys, signWithKey } from '../src/signing-key.js';

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');

const SECRET_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'priv', 'oth'];

function tmpDir(prefix: string): string {
  return mkdtempSync(path.join(os.tmpdir(), prefix));
}

function generateFixtures(out: string): void {
  execFileSync('python3', [path.join(repoRoot, 'examples', 'client-keys', 'generate.py'), '--out', out, '--seed', path.join(repoRoot, 'examples', 'seed.yaml')], { stdio: 'pipe' });
}

async function parseClients(configText: string, dir: string) {
  const runtime = await parseSutConfig(configText, dir);
  assert.ok(runtime.clientKeys);
  return runtime.clientKeys!;
}

test('generator is deterministic and verifies (x, y) parity with the seed', () => {
  const a = tmpDir('ck-det-a-');
  const b = tmpDir('ck-det-b-');
  try {
    generateFixtures(a);
    generateFixtures(b);
    for (const name of ['client-assertion.key.pem', 'client-assertion-unregistered.key.pem']) {
      assert.equal(readFileSync(path.join(a, name), 'utf8'), readFileSync(path.join(b, name), 'utf8'), `${name} must be byte-identical across runs`);
    }
    for (const name of ['client-assertion.key.pem', 'client-assertion-unregistered.key.pem', 'client-assertion-rsa.key.pem']) {
      const mode = statSync(path.join(a, name)).mode & 0o777;
      assert.equal(mode, 0o600, `${name} must be mode 0600, got ${mode.toString(8)}`);
    }
    // sut-config.yaml references all three generated keys with the right algs.
    const config = readFileSync(path.join(a, 'sut-config.yaml'), 'utf8');
    assert.match(config, /client-assertion:\n\s+keyFile: client-assertion\.key\.pem\n\s+alg: ES256/);
    assert.match(config, /client-assertion-rsa:\n\s+keyFile: client-assertion-rsa\.key\.pem\n\s+alg: RS256/);
    assert.doesNotMatch(config, /PRIVATE KEY/);
  } finally {
    rmSync(a, { recursive: true, force: true });
    rmSync(b, { recursive: true, force: true });
  }
});

test('--seed rejects a seed whose client-jwt (x, y) does not match the derived key', () => {
  const out = tmpDir('ck-seed-bad-');
  try {
    const seed = path.join(out, 'seed.yaml');
    const original = readFileSync(path.join(repoRoot, 'examples', 'seed.yaml'), 'utf8');
    writeFileSync(seed, original.replace('x: 235TEyO39f-aig8_I2QIY51b_vwt7lDkh7ixt0gARYk', 'x: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'), 'utf8');
    assert.throws(() => execFileSync('python3', [path.join(repoRoot, 'examples', 'client-keys', 'generate.py'), '--out', out, '--seed', seed], { stdio: 'pipe' }));
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test('valid PEM and JWK private keys preload and rebuild a public-only publicJwk', async () => {
  const out = tmpDir('ck-load-');
  try {
    generateFixtures(out);
    const pem = readFileSync(path.join(out, 'client-assertion.key.pem'), 'utf8');
    writeFileSync(path.join(out, 'k.pem'), pem, 'utf8');
    const pemRun = await parseClients('clientKeys:\n  client-assertion:\n    keyFile: k.pem\n    alg: ES256\n', out);

    // JWK form: the same private key, exported as a private JWK.
    const keyObject = createPrivateKey(pem);
    const privateJwk = keyObject.export({ format: 'jwk' }) as Record<string, unknown>;
    writeFileSync(path.join(out, 'key.json'), JSON.stringify(privateJwk), 'utf8');
    const jwkRun = await parseClients('clientKeys:\n  client-assertion:\n    keyFile: key.json\n    alg: ES256\n', out);

    for (const cfg of [pemRun['client-assertion']!, jwkRun['client-assertion']!]) {
      assert.equal(cfg.publicJwk.crv, 'P-256');
      assert.equal(cfg.publicJwk.x, '235TEyO39f-aig8_I2QIY51b_vwt7lDkh7ixt0gARYk');
      assert.equal(cfg.publicJwk.y, 'WuXdBidtpk-nPjvyzDqQabe7t70DxNBMqdwuAkMLDes');
      for (const field of SECRET_FIELDS) assert.ok(!(field in cfg.publicJwk), `publicJwk must never expose ${field}`);
      assert.equal(defaultAlgForKey(cfg.publicJwk), 'ES256');
      assert.ok(isAlgCompatibleWithKey('ES256', cfg.publicJwk));
    }

    // preload + load round-trip rebuilds the same public JWK and no secret.
    const store = new Map<string, string>();
    preloadClientKeys(store, jwkRun);
    const loaded = loadConfiguredClientKey(store, 'client-assertion');
    assert.ok(loaded);
    assert.equal(loaded!.alg, 'ES256');
    assert.deepEqual(loaded!.publicJwk, jwkRun['client-assertion']!.publicJwk);
    for (const field of SECRET_FIELDS) assert.ok(!(field in loaded!.publicJwk));
    assert.equal(loadConfiguredClientKey(store, 'not-a-kid'), undefined);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

// Assert a compact JWT's ES256 P-1363 signature verifies (ok) against the given public key.
function verifyCompact(token: string, publicKey: ReturnType<typeof createPublicKey>, ok: boolean, msg: string): void {
  const [h, p, sig] = token.split('.');
  assert.equal(verify('sha256', Buffer.from(`${h}.${p}`), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig!, 'base64url')), ok, msg);
}

test('production clientAssertion/requestObject sign with the configured key and verify via kid lookup in the seed JWKS', async () => {
  const out = tmpDir('ck-sign-');
  try {
    generateFixtures(out);
    // Model the SUT registry (kid -> public JWK) from the seed coordinates; verification resolves kid here, never trusting header jwk.
    const seedJwk = { kty: 'EC', crv: 'P-256', x: '235TEyO39f-aig8_I2QIY51b_vwt7lDkh7ixt0gARYk', y: 'WuXdBidtpk-nPjvyzDqQabe7t70DxNBMqdwuAkMLDes' };
    const registry = new Map<string, Record<string, string>>([['client-assertion', seedJwk]]);
    const seedPublicKey = createPublicKey({ key: seedJwk, format: 'jwk' });

    const store = new Map<string, string>();
    preloadClientKeys(store, {
      'client-assertion': { keyPem: readFileSync(path.join(out, 'client-assertion.key.pem'), 'utf8'), publicJwk: seedJwk },
      'client-assertion-rsa': { keyPem: readFileSync(path.join(out, 'client-assertion-rsa.key.pem'), 'utf8'), publicJwk: { kty: 'RSA', n: '', e: '' } },
    });
    const ctx = { send: async () => ({ status: 200, headers: {}, body: {} }), scope: new Map<string, string>(), with: {} as Record<string, unknown>, signingKeys: store };

    const assertion = await clientAssertion({ ...ctx, with: { kid: 'client-assertion' } });
    const aBody = assertion.body as Record<string, unknown>;
    assert.equal(aBody.kid, 'client-assertion', 'client-assertion must publish the configured kid');
    assert.deepEqual(registry.get(aBody.kid as string), seedJwk, 'kid resolves to the registered seed JWK');
    assert.deepEqual(aBody.jwk, seedJwk, 'client-assertion must publish the configured registered JWK');
    verifyCompact(aBody.assertion as string, seedPublicKey, true, 'client-assertion signature must verify against the seed-registered JWK');

    const req = await requestObject({ ...ctx, with: { kid: 'client-assertion', client_id: 'client-jwt' } });
    const rBody = req.body as Record<string, unknown>;
    assert.deepEqual(rBody.jwk, seedJwk, 'request-object must publish the configured registered JWK');
    verifyCompact(rBody.request as string, seedPublicKey, true, 'request-object signature must verify against the seed-registered JWK');

    // An unconfigured kid falls back to a fresh ephemeral key.
    const unregistered = await clientAssertion({ ...ctx, with: { kid: 'some-other-kid' } });
    const uBody = unregistered.body as Record<string, unknown>;
    assert.notDeepEqual(uBody.jwk, seedJwk, 'an unconfigured kid must fall back to a fresh ephemeral key');
    verifyCompact(uBody.assertion as string, seedPublicKey, false, 'an ephemeral-key signature must not verify against the seed JWK');

    // The RSA negative-control key signs and verifies against its own public half.
    const rsa = loadConfiguredClientKey(store, 'client-assertion-rsa');
    assert.ok(rsa);
    assert.equal(verify('sha256', Buffer.from('hello'), createPublicKey({ key: rsa!.publicJwk, format: 'jwk' }), Buffer.from(signWithKey(rsa!.privateKey, 'RS256', 'hello'), 'base64url')), true, 'RS256 signature must verify against its public JWK');

    assert.throws(() => defaultAlgForKey({ kty: 'AKP', pub: 'x' }), /missing its alg/, 'a missing AKP alg is diagnosed');
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test('AKP (ML-DSA) private JWK loads, preserves alg, preloads with no secret leak', async () => {
  const out = tmpDir('ck-akp-');
  try {
    const akp = generateKeyPairSync('ml-dsa-65');
    const akpJwk = akp.privateKey.export({ format: 'jwk' }) as Record<string, unknown>;
    writeFileSync(path.join(out, 'akp.json'), JSON.stringify(akpJwk), 'utf8');
    const run = await parseClients('clientKeys:\n  ml:\n    keyFile: akp.json\n', out);
    const cfg = run['ml']!;
    assert.equal(cfg.publicJwk.kty, 'AKP');
    assert.equal(cfg.publicJwk.alg, 'ML-DSA-65');
    assert.ok(cfg.publicJwk.pub, 'AKP public JWK carries pub (RFC 9964 public key)');
    for (const field of SECRET_FIELDS) assert.ok(!(field in cfg.publicJwk), `AKP publicJwk must never expose ${field}`);

    const store = new Map<string, string>();
    preloadClientKeys(store, run);
    const loaded = loadConfiguredClientKey(store, 'ml');
    assert.ok(loaded);
    const sig = signWithKey(loaded!.privateKey, 'ML-DSA-65', 'signing-input');
    assert.equal(verify(null, Buffer.from('signing-input'), loaded!.privateKey, Buffer.from(sig, 'base64url')), true, 'ML-DSA signature verifies against its own key');
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test('a configured non-default-alg key signs consistently (header.alg == signature alg)', async () => {
  // P-384 EC key declared ES384: header alg, embedded crv and signature must agree.
  const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const p384pub = p384.publicKey.export({ format: 'jwk' }) as Record<string, string | undefined>;
  const ecJwk = { kty: 'EC', crv: 'P-384', x: String(p384pub.x), y: String(p384pub.y) };
  const store = new Map<string, string>();
  preloadClientKeys(store, { es384: { keyPem: p384.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(), publicJwk: ecJwk, alg: 'ES384' } });
  const ctx = { send: async () => ({ status: 200, headers: {}, body: {} }), scope: new Map<string, string>(), with: {} as Record<string, unknown>, signingKeys: store };
  const pubKey = createPublicKey({ key: ecJwk, format: 'jwk' });
  const check = (token: string) => {
    const [h, p, s] = token.split('.');
    const header = JSON.parse(Buffer.from(h!, 'base64url').toString()) as { alg: string; jwk: { crv: string } };
    assert.equal(header.alg, 'ES384', 'header alg matches the configured ES384');
    assert.equal(header.jwk.crv, 'P-384', 'embedded jwk carries P-384');
    assert.equal(verify('sha384', Buffer.from(`${h}.${p!}`), { key: pubKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(s!, 'base64url')), true, 'ES384 sha384 signature verifies');
  };
  // Explicit embed_jwk:true preserves this Slice-2 assertion's focus on alg/crv
  // consistency; the Slice-3 default is kid-only (RFC 8725 §3.10).
  const ca = await clientAssertion({ ...ctx, with: { kid: 'es384', iss: 'c', sub: 'c', aud: 'u', embed_jwk: true } });
  check((ca.body as Record<string, unknown>).assertion as string);
  const ro = await requestObject({ ...ctx, with: { kid: 'es384', client_id: 'c', embed_jwk: true } });
  check((ro.body as Record<string, unknown>).request as string);

  // RSA key declared PS256: the declared alg is honored, not defaulted to RS256.
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsapub = rsa.publicKey.export({ format: 'jwk' }) as Record<string, string | undefined>;
  const store2 = new Map<string, string>();
  preloadClientKeys(store2, { ps256: { keyPem: rsa.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(), publicJwk: { kty: 'RSA', n: String(rsapub.n), e: String(rsapub.e) }, alg: 'PS256' } });
  assert.equal(loadRsaSigningKey(store2, 'ps256').alg, 'PS256', 'declared RSA alg is honored, not defaulted to RS256');
});

test('fail-closed negatives: empty map, public-only PEM/JWK, malformed PEM, unknown key, weak RSA, secp256k1, alg/kty mismatch, duplicate kid', async () => {
  const out = tmpDir('ck-neg-');
  try {
    generateFixtures(out);
    const ecdsa = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    await assert.rejects(() => parseClients('clientKeys: {}\n', out), /at least one key/, 'empty clientKeys map is rejected');
    const pubPem = ecdsa.publicKey.export({ format: 'pem', type: 'spki' }).toString();
    writeFileSync(path.join(out, 'pub.pem'), pubPem, 'utf8');
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: pub.pem\n', out), /not a valid private key/, 'public-only PEM is rejected');
    const privJwk = ecdsa.privateKey.export({ format: 'jwk' }) as Record<string, unknown>;
    delete privJwk.d;
    writeFileSync(path.join(out, 'pub.json'), JSON.stringify(privJwk), 'utf8');
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: pub.json\n', out), /not a valid private key/, 'public-only JWK is rejected');
    writeFileSync(path.join(out, 'malformed.pem'), 'this is not a key', 'utf8');
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: malformed.pem\n', out), /not a valid private key/, 'malformed PEM is rejected');
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: client-assertion.key.pem\n    bogus: 1\n', out), /unknown key "bogus"/, 'unknown clientKeys entry key is rejected');
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: client-assertion.key.pem\n  k:\n    keyFile: client-assertion-unregistered.key.pem\n', out), /Map keys must be unique/, 'duplicate clientKeys kid is rejected');
    execFileSync('openssl', ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:1024', '-out', path.join(out, 'weak-rsa.pem')], { stdio: 'pipe' });
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: weak-rsa.pem\n    alg: RS256\n', out), /modulus must be at least 2048/, 'weak RSA-1024 is rejected');
    execFileSync('openssl', ['ecparam', '-name', 'secp256k1', '-genkey', '-noout', '-out', path.join(out, 'secp256k1.pem')], { stdio: 'pipe' });
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: secp256k1.pem\n    alg: ES256\n', out), /unsupported EC curve/, 'secp256k1 is rejected');
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: client-assertion-rsa.key.pem\n    alg: ES256\n', out), /alg ES256 is incompatible with key type RSA/, 'ES256 over RSA is rejected');
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: client-assertion.key.pem\n    alg: RS256\n', out), /alg RS256 is incompatible with key type EC/, 'RS256 over EC is rejected');
    await assert.rejects(() => parseClients('clientKeys:\n  k:\n    keyFile: client-assertion.key.pem\n    alg: ES384\n', out), /alg ES384 is incompatible with key type EC/, 'ES384 over P-256 is rejected');
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});
