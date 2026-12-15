/**
 * C-ALG/2 runner and seed-schema regression tests.
 *
 * The metadata/JWKS matcher must fail closed (no vacuous pass), the JWT
 * signing helper can produce a deliberate alg/kty mismatch, the seed schema
 * accepts the new fixture and rejects none/HS* per-client algs, and the
 * `algAgility` harness capability rejects unknown keys.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv2020 } from 'ajv/dist/2020.js';
import addFormatsModule from 'ajv-formats';
import { parse as parseYaml } from 'yaml';
import { algJwksProblems, checkAlgJwks, jwkAlgConsistent, keyCompatibleWithAlg, ASYMMETRIC_ALGS, AKP_PUB_BYTES, ML_DSA_ALGS } from '../src/alg-agility.js';
import { clientAssertion } from '../src/client-assertion.js';
import { decodeJwtSegments } from '../src/jwt.js';
import { parseSutConfig } from '../src/sut-runtime.js';
import type { HelperContext } from '../src/runner.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function keyJwk(alg: string): Record<string, unknown> {
  if (alg === 'EdDSA') {
    const { publicKey } = generateKeyPairSync('ed25519');
    return { ...publicKey.export({ format: 'jwk' }), kid: 'k-ed', alg, use: 'sig' } as Record<string, unknown>;
  }
  if (alg.startsWith('ES')) {
    const curve = alg === 'ES256' ? 'P-256' : alg === 'ES384' ? 'P-384' : 'P-521';
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: curve });
    return { ...publicKey.export({ format: 'jwk' }), kid: `k-${alg}`, alg, use: 'sig' } as Record<string, unknown>;
  }
  if (alg.startsWith('ML-DSA-')) {
    const { publicKey } = generateKeyPairSync(alg.toLowerCase() as 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87');
    return { ...publicKey.export({ format: 'jwk' }), kid: `k-${alg}`, use: 'sig' } as Record<string, unknown>;
  }
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { ...publicKey.export({ format: 'jwk' }), kid: `k-${alg}`, alg, use: 'sig' } as Record<string, unknown>;
}

const jwks = { keys: ASYMMETRIC_ALGS.map((alg) => keyJwk(alg)) };
const metadata = {
  id_token_signing_alg_values_supported: ['RS256', 'PS256', 'ES256', 'ES384', 'ES512', 'EdDSA', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
  introspection_signing_alg_values_supported: ['RS256', 'PS256'],
};

function helperCtx(
  withArgs: Record<string, unknown>,
  configured = true,
  scope = new Map<string, string>(),
  pqDefault = false,
  baseUrl?: string,
  signingKeys?: Map<string, string>,
  httpCaptures?: Set<string>,
): HelperContext {
  return {
    with: withArgs,
    scope,
    signingKeys: signingKeys ?? new Map<string, string>(),
    ...(httpCaptures !== undefined ? { httpCaptures } : {}),
    send: async () => ({ status: 0, headers: {} }),
    ...(configured ? { sut: { algAgility: {}, ...(pqDefault ? { pqDefault: {} } : {}) } } : {}),
    ...(baseUrl !== undefined ? { baseUrl } : {}),
  } as unknown as HelperContext;
}

// A scope carrying a metadata/JWKS pair as {{var}} capture references, mirroring
// what a scenario captures from discovery/JWKS requests, plus the `httpCaptures`
// set the runner populates when those values come from an actual HTTP response.
// `checkAlgJwks`'s pq-default provenance check requires both documents to be
// scope-bound captures from the SUT (never literal objects or helper output).
function pqCaptureScope(metadataDoc: Record<string, unknown>, jwksDoc: Record<string, unknown>): { scope: Map<string, string>; httpCaptures: Set<string> } {
  return {
    scope: new Map<string, string>([
      ['metadata', JSON.stringify(metadataDoc)],
      ['jwks', JSON.stringify(jwksDoc)],
    ]),
    httpCaptures: new Set<string>(['metadata', 'jwks']),
  };
}

test('the D-ALG-3 metadata/JWKS cross-check passes on a fully provisioned pair', async () => {
  assert.deepEqual(algJwksProblems(metadata, jwks), []);
  const result = await checkAlgJwks(helperCtx({ metadata, jwks }));
  assert.equal(result.status, 200);
  assert.deepEqual(result.body, { checked: true, members: ['id_token_signing_alg_values_supported', 'introspection_signing_alg_values_supported'], keys: ASYMMETRIC_ALGS.length });
});

test('every advertised asymmetric alg has a keyed JWK, including ES384 crv and EdDSA OKP', () => {
  const es384 = jwks.keys.find((key) => key.alg === 'ES384')!;
  assert.equal(keyCompatibleWithAlg(es384, 'ES384'), true);
  assert.equal(keyCompatibleWithAlg(es384, 'ES256'), false, 'P-384 key cannot sign ES256');
  const eddsa = jwks.keys.find((key) => key.alg === 'EdDSA')!;
  assert.equal(keyCompatibleWithAlg(eddsa, 'EdDSA'), true);
  assert.equal(keyCompatibleWithAlg({ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA' }, 'EdDSA'), false, 'unkeyed JWK does not satisfy the check');
});

test('a JWK alg inconsistent with kty/crv is rejected', () => {
  const bad = { keys: [{ ...jwks.keys.find((key) => key.alg === 'ES256')!, alg: 'RS256' }] };
  assert.equal(jwkAlgConsistent(bad.keys[0]), false);
  assert.ok(algJwksProblems(metadata, bad).some((p) => p.includes('inconsistent')));
  assert.equal(jwkAlgConsistent({ kty: 'EC', crv: 'P-256' }), true, 'omitted alg stays allowed (RFC 7517 4.4)');
  assert.equal(jwkAlgConsistent({ kty: 'oct', alg: 'HS256' }), true, 'a symmetric alg is not a JWS signing-alg claim');
  assert.equal(jwkAlgConsistent({ kty: 'EC', crv: 'P-256', alg: 'PS256' }), false, 'EC/PS mismatch is rejected');
});

test('the matcher cannot pass vacuously: empty/missing JWKS, missing metadata, empty algs', async () => {
  assert.ok(algJwksProblems(metadata, { keys: [] }).length > 0, 'empty JWKS fails');
  assert.ok(algJwksProblems(metadata, { keys: [{ kty: 'RSA' }] }).length > 0, 'unadvertisable JWKS fails');
  assert.ok(algJwksProblems(undefined, jwks).length > 0, 'missing metadata fails');
  assert.ok(algJwksProblems({}, jwks).length > 0, 'metadata without members fails');
  assert.ok(algJwksProblems({ id_token_signing_alg_values_supported: [] }, jwks).length > 0, 'empty alg list fails');
  assert.ok(algJwksProblems(metadata, jwks, []).length > 0, 'no checked members fails');
  for (const [m, j] of [[metadata, { keys: [] }], [undefined, jwks], [{}, jwks]] as const) {
    await assert.rejects(checkAlgJwks(helperCtx({ metadata: m, jwks: j })), /check-alg-jwks:/);
  }
});

test('a JWK missing for an advertised alg fails; unconfigured harness capability throws', async () => {
  const missing = { keys: jwks.keys.filter((key) => key.alg !== 'EdDSA') };
  assert.ok(algJwksProblems(metadata, missing).some((p) => p.includes('EdDSA')));
  await assert.rejects(checkAlgJwks(helperCtx({ metadata, jwks: missing })), /EdDSA/);
  await assert.rejects(checkAlgJwks(helperCtx({ metadata, jwks }, false)), /alg-agility is not configured/);
  await assert.rejects(checkAlgJwks(helperCtx({ metadata: '{{unbound}}', jwks })), /unbound variable/);
});

test('require_pq_default fails closed without pqDefault, without ML-DSA-65 metadata, and without an AKP ML-DSA-65 JWKS key', async () => {
  const baseUrl = 'http://127.0.0.1:9002';
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const akp = { ...publicKey.export({ format: 'jwk' }), kid: 'k-pq', use: 'sig' } as Record<string, unknown>;
  const pqMetadata = {
    issuer: baseUrl,
    id_token_signing_alg_values_supported: [...metadata.id_token_signing_alg_values_supported, 'ML-DSA-65'],
    introspection_signing_alg_values_supported: [...metadata.introspection_signing_alg_values_supported, 'ML-DSA-65'],
  };
  const noIntrospection = { issuer: baseUrl, id_token_signing_alg_values_supported: [...metadata.id_token_signing_alg_values_supported, 'ML-DSA-65'] };
  const pqJwks = { keys: [...jwks.keys, akp] };
  // pq-default must be bound to scope-bound captures, so build a context from
  // {{var}} references + the documents captured in the scope.
  const pqctx = (md: Record<string, unknown>, jk: Record<string, unknown>, opts: { pqDefault?: boolean; requirePq?: unknown } = {}): HelperContext => {
    const { scope, httpCaptures } = pqCaptureScope(md, jk);
    return helperCtx(
      { metadata: '{{metadata}}', jwks: '{{jwks}}', require_pq_default: opts.requirePq ?? true },
      true,
      scope,
      opts.pqDefault ?? true,
      baseUrl,
      undefined,
      httpCaptures,
    );
  };

  // Missing sutConfig.pqDefault throws before anything else.
  await assert.rejects(
    checkAlgJwks(pqctx(pqMetadata, pqJwks, { pqDefault: false })),
    /pq-default is not configured/,
  );
  // A non-boolean value must fail closed too, never be silently ignored.
  await assert.rejects(
    checkAlgJwks(pqctx(pqMetadata, pqJwks, { requirePq: 'true' })),
    /require_pq_default must be boolean true/,
  );
  // Literal documents are rejected: pq-default must be proven against a SUT
  // capture, not a forged object (no HTTP request needed to write one).
  await assert.rejects(
    checkAlgJwks(helperCtx({ metadata: pqMetadata, jwks: pqJwks, require_pq_default: true }, true, new Map(), true, baseUrl)),
    /single \{\{var\}\} reference/,
  );
  // Metadata that fails to advertise ML-DSA-65 (and, when present, the
  // introspection list too) fails.
  const noMlDsa = { issuer: baseUrl, id_token_signing_alg_values_supported: ['RS256'], introspection_signing_alg_values_supported: ['RS256'] };
  await assert.rejects(
    checkAlgJwks(pqctx(noMlDsa, pqJwks)),
    /ML-DSA-65 to be advertised/,
  );
  // JWKS without an AKP ML-DSA-65 key fails.
  const classicalOnlyJwks = { keys: jwks.keys.filter((key) => key.kty !== 'AKP') };
  await assert.rejects(
    checkAlgJwks(pqctx(noIntrospection, classicalOnlyJwks)),
    /AKP ML-DSA-65 key in the JWKS/,
  );
  // An AKP key with the correct pub but no `alg` is NOT a conforming
  // ML-DSA-65 key (RFC 9964 makes `alg` REQUIRED): require_pq_default's
  // keyCompatibleWithAlg check must reject it, so it cannot satisfy the
  // pq-default fail-closed path even though algJwksProblems would later.
  const algLessAkp = { ...akp } as Record<string, unknown>;
  delete algLessAkp.alg;
  await assert.rejects(
    checkAlgJwks(pqctx(noIntrospection, { keys: [...jwks.keys.filter((k) => k.kty !== 'AKP'), algLessAkp] })),
    /AKP ML-DSA-65 key in the JWKS/,
  );
  // The good case passes and returns the checked members + key count.
  const goodJwks = { keys: [...jwks.keys, akp] };
  const result = await checkAlgJwks(pqctx(noIntrospection, goodJwks));
  assert.equal(result.status, 200);
  assert.deepEqual(result.body, {
    checked: true,
    members: ['id_token_signing_alg_values_supported', 'introspection_signing_alg_values_supported'],
    keys: ASYMMETRIC_ALGS.length + 1,
  });
});

test('require_pq_default checks the captured metadata comes from the SUT under test (issuer exactly matches the base URL)', async () => {
  const baseUrl = 'http://127.0.0.1:9002';
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const akp = { ...publicKey.export({ format: 'jwk' }), kid: 'k-pq', use: 'sig' };
  const { publicKey: rsaPublic } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsa = { ...rsaPublic.export({ format: 'jwk' }), kid: 'k-rs256', alg: 'RS256', use: 'sig' };
  const selfMetadata = {
    issuer: baseUrl,
    id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-65'],
  };
  const selfJwks = { keys: [rsa, akp] };
  const pqCtx = (md: Record<string, unknown>, jk: Record<string, unknown>, captures = pqCaptureScope(md, jk)): HelperContext => {
    return helperCtx(
      { metadata: '{{metadata}}', jwks: '{{jwks}}', require_pq_default: true },
      true,
      captures.scope,
      true,
      baseUrl,
      undefined,
      captures.httpCaptures,
    );
  };
  // Same-issuer (exact) passes (documents as {{var}} captures from HTTP).
  const ok = await checkAlgJwks(pqCtx(selfMetadata, selfJwks));
  assert.equal(ok.status, 200);
  // A foreign issuer (another SUT's discovery document) fails closed.
  const foreign = { ...selfMetadata, issuer: 'http://127.0.0.1:1' };
  await assert.rejects(
    checkAlgJwks(pqCtx(foreign, selfJwks)),
    /issuer does not exactly match the SUT base URL/,
  );
  // A same-origin issuer on a different path fails closed (exact identity,
  // not merely origin equality — a different directory is a different SUT).
  const differentPath = { ...selfMetadata, issuer: 'http://127.0.0.1:9002/other' };
  await assert.rejects(
    checkAlgJwks(pqCtx(differentPath, selfJwks)),
    /issuer does not exactly match the SUT base URL/,
  );
  // A non-URL issuer fails closed rather than being silently skipped.
  await assert.rejects(
    checkAlgJwks(pqCtx({ ...selfMetadata, issuer: 'not a url' }, selfJwks)),
    /not an absolute URL/,
  );
  // A document reference that is not a single {{var}} (embedded literal text)
  // is rejected: an inert `{{` marker beside literal content cannot name a
  // capture unambiguously.
  await assert.rejects(
    checkAlgJwks(helperCtx({ metadata: '{"x":{{metadata}}}', jwks: '{{jwks}}', require_pq_default: true }, true, pqCaptureScope(selfMetadata, selfJwks).scope, true, baseUrl, undefined, pqCaptureScope(selfMetadata, selfJwks).httpCaptures)),
    /single \{\{var\}\} reference/,
  );
  // A {{var}} reference that was NOT captured from an HTTP response (e.g. a
  // helper output or harness-supplied value) is rejected: provenance requires
  // the value came from the SUT this run.
  const noHttpProvenance = helperCtx(
    { metadata: '{{metadata}}', jwks: '{{jwks}}', require_pq_default: true },
    true,
    pqCaptureScope(selfMetadata, selfJwks).scope,
    true,
    baseUrl,
    undefined,
    // httpCaptures OMITTED entirely (and separately, not containing the refs).
  );
  await assert.rejects(checkAlgJwks(noHttpProvenance), /was not captured from the SUT/);
  const partialProvenance = helperCtx(
    { metadata: '{{metadata}}', jwks: '{{jwks}}', require_pq_default: true },
    true,
    pqCaptureScope(selfMetadata, selfJwks).scope,
    true,
    baseUrl,
    undefined,
    new Set<string>(['metadata']), // jwks missing
  );
  await assert.rejects(checkAlgJwks(partialProvenance), /was not captured from the SUT/);
});

test('jwkAlgConsistent rejects AKP keys missing alg/pub, with wrong pub length, or carrying priv', () => {
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const good = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  assert.equal(jwkAlgConsistent(good), true, 'a well-formed AKP key is consistent');
  // AKP requires alg (RFC 9964: `alg` is REQUIRED).
  assert.equal(jwkAlgConsistent({ ...good, alg: undefined }), false, 'AKP key missing alg fails');
  // AKP requires pub.
  assert.equal(jwkAlgConsistent({ kty: 'AKP', alg: 'ML-DSA-65' }), false, 'AKP key missing pub fails');
  // Wrong pub length (a truncated pub) fails.
  assert.equal(jwkAlgConsistent({ kty: 'AKP', alg: 'ML-DSA-65', pub: (good.pub as string).slice(0, 16) }), false, 'wrong pub length fails');
  // Carrying priv fails (RFC 9964: priv MUST NOT appear in a public key).
  assert.equal(jwkAlgConsistent({ ...good, priv: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }), false, 'priv in a public AKP key fails');
  assert.equal(jwkAlgConsistent({ ...good, d: 'x' }), false, 'd in a public AKP key fails');
  // An AKP key whose alg is a non-ML-DSA/JWS value fails.
  assert.equal(jwkAlgConsistent({ kty: 'AKP', alg: 'RS256', pub: good.pub }), false, 'AKP key with a non-ML-DSA alg fails');
});

test('an AKP key must be published with use:sig, but classical keys may omit use', () => {
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const akp = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  // RFC 9964 §3: an AKP key is a signing key and MUST carry use:sig locally.
  assert.equal(keyCompatibleWithAlg({ ...akp, kid: 'pq', use: 'sig' }, 'ML-DSA-65'), true);
  assert.equal(keyCompatibleWithAlg({ ...akp, kid: 'pq' }, 'ML-DSA-65'), false, 'AKP without use:sig is rejected');
  // Classical keys keep the RFC 7517 OPTIONAL use (compatibility is unchanged).
  const rsa = (() => { const { publicKey: p } = generateKeyPairSync('rsa', { modulusLength: 2048 }); return p.export({ format: 'jwk' }) as Record<string, unknown>; })();
  assert.equal(keyCompatibleWithAlg({ ...rsa, kid: 'rsa' }, 'RS256'), true, 'RSA without use stays compatible');
});

test('a mixed JWKS cannot smuggle a non-conforming AKP key past candidate selection', () => {
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const akp = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  const good = { ...akp, kid: 'k-good', use: 'sig' };
  const { publicKey: rsaPublic } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsa = { ...rsaPublic.export({ format: 'jwk' }), kid: 'k-rs256', alg: 'RS256', use: 'sig' };
  const md = { id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-65'] };
  // One good AKP plus another AKP missing use:sig / use:enc / kid must fail the
  // per-key publication check, not pass on the strength of the good key.
  const missingUse = { ...akp, kid: 'k-bad' };
  const encUse = { ...akp, kid: 'k-enc', use: 'enc' };
  const noKid = { ...akp, use: 'sig' };
  for (const bad of [missingUse, encUse, noKid]) {
    const keys = [rsa, good, bad] as Record<string, unknown>[];
    assert.ok(algJwksProblems(md, { keys }).length > 0, `malformed AKP beside a good key must fail: ${JSON.stringify(bad)}`);
  }
  // A JWKS with only well-formed AKP keys passes.
  assert.deepEqual(algJwksProblems(md, { keys: [rsa, good] }), []);
});

test('ML-DSA algs and AKP pub byte sizes match RFC 9964 Table 1', () => {
  assert.deepEqual([...ML_DSA_ALGS], ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
  assert.equal(AKP_PUB_BYTES['ML-DSA-44'], 1312);
  assert.equal(AKP_PUB_BYTES['ML-DSA-65'], 1952);
  assert.equal(AKP_PUB_BYTES['ML-DSA-87'], 2592);
  assert.ok(ASYMMETRIC_ALGS.includes('ML-DSA-65'));
});

test('client-assertion with key_kty RSA signs with RSA while the header says ES256', async () => {
  const withArgs = { iss: 'c', sub: 'c', aud: 'u', alg: 'ES256', key_kty: 'RSA', kid: 'mismatch' };
  const scope = new Map<string, string>();
  // Signing keys live in the run-wide HelperContext.signingKeys store, never in
  // the scenario scope, so the store must be shared across the two assertions.
  const signingKeys = new Map<string, string>();
  const response = await clientAssertion(helperCtx(withArgs, true, scope, false, undefined, signingKeys));
  const body = response.body as { assertion: string; jwk: Record<string, string> };
  const { header } = decodeJwtSegments(body.assertion) as { header: Record<string, unknown> };
  assert.equal(header.alg, 'ES256');
  assert.equal(body.jwk.kty, 'RSA');
  assert.equal(body.jwk.d, undefined, 'no private key material in the helper output');
  const [h, p, s] = body.assertion.split('.');
  const key = createPublicKey({ key: body.jwk as never, format: 'jwk' });
  assert.equal(verify('sha256', Buffer.from(`${h}.${p}`), { key }, Buffer.from(s!, 'base64url')), true);
  const second = await clientAssertion(helperCtx({ ...withArgs, alg: 'RS256' }, true, scope, false, undefined, signingKeys));
  assert.equal(((second.body as { jwk: Record<string, string> }).jwk.n), body.jwk.n, 'the named RSA key is reused');
});

test('client-assertion rejects an unknown key_kty', async () => {
  await assert.rejects(clientAssertion(helperCtx({ iss: 'c', sub: 'c', aud: 'u', key_kty: 'OKP' })), /key_kty/);
});

test('seed schema accepts the alg-agility fixture and existing seeds', async () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
  (addFormatsModule as unknown as (a: Ajv2020) => void)(ajv);
  const schema = JSON.parse(await readFile(path.join(repoRoot, 'schemas', 'seed.schema.json'), 'utf8')) as object;
  const valid = ajv.compile(schema);
  for (const name of ['seed.yaml', 'seed-logout.yaml', 'seed-alg-agility.yaml', 'seed-pqc.yaml', 'seed-pqc-default.yaml']) {
    const seed = parseYaml(await readFile(path.join(repoRoot, 'examples', name), 'utf8'));
    assert.equal(valid(seed), true, `${name} stays schema-valid: ${ajv.errorsText(valid.errors)}`);
  }
  // The pq-default probe relies on an ML-DSA-65 AKP key in JWKS/metadata coming
  // only from the server-created default: seed-pqc-default.yaml must therefore
  // carry zero ML-DSA-* signing keys (else accidental pre-provisioning could
  // invalidate the §7.16 probe).
  const pqDefaultSeed = parseYaml(await readFile(path.join(repoRoot, 'examples', 'seed-pqc-default.yaml'), 'utf8')) as {
    signingKeys?: { alg?: string }[];
  };
  assert.equal(
    (pqDefaultSeed.signingKeys ?? []).some((key) => (key.alg ?? '').startsWith('ML-DSA-')),
    false,
    'seed-pqc-default.yaml must contain zero ML-DSA-* signing keys',
  );
});

test('Ed448 OKP keys satisfy advertised EdDSA (RFC 8037 3.1)', () => {
  const { publicKey } = generateKeyPairSync('ed448');
  const ed448 = { ...publicKey.export({ format: 'jwk' }), kid: 'k-ed448', alg: 'EdDSA', use: 'sig' } as Record<string, unknown>;
  assert.equal(ed448.crv, 'Ed448');
  assert.equal(keyCompatibleWithAlg(ed448, 'EdDSA'), true);
  assert.equal(jwkAlgConsistent(ed448), true);
  const eddsaJwks = { keys: jwks.keys.filter((key) => key.alg !== 'EdDSA').concat(ed448) };
  assert.deepEqual(algJwksProblems(metadata, eddsaJwks), []);
});

test('encryption keys and kid-less JWKs do not fail the kty/crv consistency check', () => {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const enc = { ...publicKey.export({ format: 'jwk' }), kid: 'k-enc', alg: 'RSA-OAEP-256', use: 'enc' };
  assert.equal(jwkAlgConsistent(enc), true, 'an encryption alg is not a signing-alg claim');
  assert.equal(jwkAlgConsistent({ kty: 'oct', alg: 'A128GCM' }), true, 'symmetric keys are out of scope');
  const noKid = { kty: 'RSA', n: 'abc', alg: 'PS256' };
  assert.equal(jwkAlgConsistent(noKid), true, 'kid/use are OPTIONAL in RFC 7517');
  assert.equal(keyCompatibleWithAlg(noKid, 'PS256'), false, 'but it cannot satisfy an advertised alg');
  const withEnc = { keys: [...jwks.keys, enc, noKid] };
  assert.deepEqual(algJwksProblems(metadata, withEnc), []);
});

test('an OP without JWT introspection passes by default, but explicit requests stay mandatory', async () => {
  const noIntrospection = { id_token_signing_alg_values_supported: metadata.id_token_signing_alg_values_supported };
  assert.deepEqual(algJwksProblems(noIntrospection, jwks), []);
  const result = await checkAlgJwks(helperCtx({ metadata: noIntrospection, jwks }));
  assert.equal(result.status, 200);
  assert.ok(algJwksProblems(noIntrospection, jwks, ['introspection_signing_alg_values_supported'], []).length > 0);
  await assert.rejects(
    checkAlgJwks(helperCtx({ metadata: noIntrospection, jwks, algs: ['introspection_signing_alg_values_supported'] })),
    /introspection_signing_alg_values_supported/,
  );
  const emptyIntrospection = { ...noIntrospection, introspection_signing_alg_values_supported: [] };
  assert.ok(algJwksProblems(emptyIntrospection, jwks).length > 0, 'advertised-but-empty still fails by default');
});

test('seed schema rejects none/HS* per-client algs and unsupported signingKeys algs', async () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
  (addFormatsModule as unknown as (a: Ajv2020) => void)(ajv);
  const valid = ajv.compile(JSON.parse(await readFile(path.join(repoRoot, 'schemas', 'seed.schema.json'), 'utf8')) as object);
  const base = parseYaml(await readFile(path.join(repoRoot, 'examples', 'seed-alg-agility.yaml'), 'utf8')) as Record<string, unknown>;
  for (const field of ['id_token_signed_response_alg', 'introspection_signed_response_alg']) {
    for (const alg of ['none', 'HS256']) {
      const bad = structuredClone(base);
      (bad.clients as Record<string, unknown>[])[0]![field] = alg;
      assert.equal(valid(bad), false, `${field}=${alg} must be rejected`);
    }
  }
  const pqKey = structuredClone(base);
  (pqKey.signingKeys as Record<string, unknown>[])[0]!.alg = 'ML-DSA-65';
  assert.equal(valid(pqKey), true, 'ML-DSA-65 signing keys are in scope for C-PQ');
  const outOfScope = structuredClone(base);
  (outOfScope.signingKeys as Record<string, unknown>[])[0]!.alg = 'FOO999';
  assert.equal(valid(outOfScope), false, 'unknown signing algs stay out of scope');
  const pqClient = structuredClone(base);
  (pqClient.clients as Record<string, unknown>[])[0]!.id_token_signed_response_alg = 'ML-DSA-65';
  assert.equal(valid(pqClient), true, 'a client may pin ML-DSA-65 for ID tokens');
  const legacy = structuredClone(base);
  (legacy.signingKeys as Record<string, unknown>[])[0]!.alg = 'HS256';
  assert.equal(valid(legacy), true, 'HS* remains accepted for backward compatibility');
});

test('seed schema rejects private key material (priv / d) in a client public JWKS', async () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
  (addFormatsModule as unknown as (a: Ajv2020) => void)(ajv);
  const valid = ajv.compile(JSON.parse(await readFile(path.join(repoRoot, 'schemas', 'seed.schema.json'), 'utf8')) as object);
  type SeedClient = { client_id: string; jwks?: { keys: Record<string, unknown>[] } };
  const pqc = parseYaml(await readFile(path.join(repoRoot, 'examples', 'seed-pqc.yaml'), 'utf8')) as { clients: SeedClient[] };
  const jwtClient = pqc.clients.find((c: SeedClient) => c.client_id === 'client-jwt-pqc')!;
  for (const field of ['priv', 'd']) {
    const bad = structuredClone(pqc);
    const entry = bad.clients.find((c: SeedClient) => c.client_id === 'client-jwt-pqc')!.jwks!.keys[0]!;
    (entry as Record<string, unknown>)[field] = field === 'priv' ? 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' : 'synthetic-private-exponent';
    assert.equal(valid(bad), false, `client JWKS key carrying ${field} must be rejected as private key material`);
  }
  // The checked-in fixture itself carries neither priv nor d.
  assert.equal(jwtClient.jwks!.keys[0]!.priv, undefined, 'seed-pqc.yaml client-jwt-pqc key has no priv');
  assert.equal((jwtClient.jwks!.keys[0] as Record<string, unknown>).d, undefined, 'seed-pqc.yaml client-jwt-pqc key has no d');
  assert.equal(valid(pqc), true, 'the checked-in seed-pqc.yaml fixture stays schema-valid');
});

test('the private_key_jwt seed key is a static RSA placeholder with no runner-minted or AKP key (matches contract)', async () => {
  // contract/sut-interface.md defers the positive private_key_jwt control to
  // R-PQ (runner key provisioning + Ticket-3 scenarios). Until then the seed
  // carries only a static, synthetic RSA placeholder for client-jwt-pqc: it is
  // NOT an AKP key, contains no {{var}} interpolation, and is not the
  // verification credential for any scenario. Pin the prose to the fixture.
  type SeedClient = { client_id: string; jwks?: { keys: Record<string, unknown>[] } };
  const pqc = parseYaml(await readFile(path.join(repoRoot, 'examples', 'seed-pqc.yaml'), 'utf8')) as { clients: SeedClient[] };
  const jwtClient = pqc.clients.find((c: SeedClient) => c.client_id === 'client-jwt-pqc')!;
  const key = jwtClient.jwks!.keys[0]!;
  assert.equal(key.kty, 'RSA', 'the placeholder is a classical RSA key, not an AKP key');
  assert.equal(key.kid, 'client-jwt-pqc-rsa');
  assert.equal(key.alg, undefined, 'no alg is pinned on the static placeholder');
  const serialized = JSON.stringify(key);
  assert.doesNotMatch(serialized, /\{\{/, 'no {{var}} capture reference in the placeholder (it is not runner-minted)');
  assert.equal((key as Record<string, unknown>).pub, undefined, 'no AKP pub field on the placeholder');
  // The placeholder is never the runner ephemeral key: the runner's signing
  // helpers mint their own keys in the run-wide store and publish only public
  // material (see jwt-signing-helpers.test.ts), so the two never collide by kid.
  assert.notEqual(key.kid, 'k1', 'the placeholder kid is not a runner key slot');
});

test('sut-config algAgility/pqDefault are optional, reject unknown keys, and need no companion values', async () => {
  assert.deepEqual(await parseSutConfig('{}', '/tmp'), {});
  assert.deepEqual((await parseSutConfig('algAgility: {}', '/tmp')).algAgility, {});
  await assert.rejects(parseSutConfig('algAgility: { path: /x }', '/tmp'), /algAgility: unknown key/);
  await assert.rejects(parseSutConfig('algAgility: 7', '/tmp'), /algAgility must be an object/);
  assert.deepEqual((await parseSutConfig('pqDefault: {}', '/tmp')).pqDefault, {});
  await assert.rejects(parseSutConfig('pqDefault: { path: /x }', '/tmp'), /pqDefault: unknown key/);
  await assert.rejects(parseSutConfig('pqDefault: 7', '/tmp'), /pqDefault must be an object/);
  assert.deepEqual(await parseSutConfig('algAgility: {}\npqDefault: {}', '/tmp'), { algAgility: {}, pqDefault: {} });
});

test('an EC key without usable P-384 point material (missing/short x or y) cannot satisfy advertised ES384', () => {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const good = { ...publicKey.export({ format: 'jwk' }), kid: 'k-es384', alg: 'ES384', use: 'sig' } as Record<string, unknown>;
  assert.equal(keyCompatibleWithAlg(good, 'ES384'), true);
  assert.equal(keyCompatibleWithAlg({ kty: 'EC', crv: 'P-384', kid: 'k', alg: 'ES384' }, 'ES384'), false, 'missing x/y fails');
  assert.equal(keyCompatibleWithAlg({ kty: 'EC', crv: 'P-384', x: 'AAAA', y: good.y, kid: 'k', alg: 'ES384' }, 'ES384'), false, 'short x fails');
  assert.equal(keyCompatibleWithAlg({ kty: 'EC', crv: 'P-256', x: good.x, y: good.y, kid: 'k', alg: 'ES384' }, 'ES384'), false, 'wrong curve fails');
  // A P-384 entry with coordinates but no kid still fails the advertised-alg loop.
  const jwksNoKid = { keys: [{ kty: 'EC', crv: 'P-384', x: good.x, y: good.y, alg: 'ES384' }] };
  const md = { id_token_signing_alg_values_supported: ['ES384'] };
  assert.ok(algJwksProblems(md, jwksNoKid).some((p) => p.includes('ES384')));
});

test('non-asymmetric advertised values (none/HS*/ML-DSA-999/HS999) are rejected, not silently dropped', () => {
  const md = { id_token_signing_alg_values_supported: ['RS256', 'none'] };
  assert.ok(algJwksProblems(md, jwks).some((p) => p.includes('non-asymmetric alg "none"')));
  for (const bad of ['HS256', 'HS999', 'ML-DSA-999', 'none']) {
    const probe = { id_token_signing_alg_values_supported: ['RS256', bad] };
    assert.ok(algJwksProblems(probe, jwks).some((p) => p.includes(`non-asymmetric alg "${bad}"`)), `${bad} must be rejected`);
  }
  // A clean asymmetric-only list stays valid.
  assert.deepEqual(algJwksProblems({ id_token_signing_alg_values_supported: ['RS256'] }, jwks), []);
});

test('forbidden_algs rejects a published key and an advertised value at the forbidden level', async () => {
  const { publicKey } = generateKeyPairSync('ml-dsa-44');
  const mldsa44 = { ...publicKey.export({ format: 'jwk' }), kid: 'k-44', use: 'sig' } as Record<string, unknown>;
  const seededPlus44 = { keys: [...jwks.keys.filter((k) => (k as { kty?: string }).kty !== 'AKP'), mldsa44] };
  const md = { id_token_signing_alg_values_supported: ['RS256'] };
  // The forbidden key fails even though it is not advertised.
  assert.ok(algJwksProblems(md, seededPlus44, undefined, undefined, ['ML-DSA-44']).some((p) => p.includes('forbidden alg "ML-DSA-44"')));
  // An advertised forbidden value fails too.
  const mdAdv = { id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-44'] };
  assert.ok(algJwksProblems(mdAdv, jwks, undefined, undefined, ['ML-DSA-44']).some((p) => p.includes('forbidden alg "ML-DSA-44"')));
  // Without the forbidden list, the same inputs are accepted (per-level is not otherwise gated).
  assert.deepEqual(algJwksProblems(mdAdv, jwks), []);
  // The helper validates with.forbidden_algs shape and passes the list through.
  const ctx = helperCtx({ metadata: md, jwks: seededPlus44, forbidden_algs: ['ML-DSA-44'] });
  await assert.rejects(checkAlgJwks(ctx), /forbidden alg "ML-DSA-44"/);
  await assert.rejects(checkAlgJwks(helperCtx({ metadata: md, jwks, forbidden_algs: [] })), /with.forbidden_algs must be a nonempty/);
  await assert.rejects(checkAlgJwks(helperCtx({ metadata: md, jwks, forbidden_algs: 'ML-DSA-44' })), /with.forbidden_algs must be a nonempty/);
});

test('require_classical_fallback requires a usable ES384 or RSA-3072 key beside the AKP key', async () => {
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const akp = { ...publicKey.export({ format: 'jwk' }), kid: 'k-pq', use: 'sig' } as Record<string, unknown>;
  const { publicKey: es384 } = generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const goodEs384 = { ...es384.export({ format: 'jwk' }), kid: 'k-es384', alg: 'ES384', use: 'sig' } as Record<string, unknown>;
  const { publicKey: rsa } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsa2048 = { ...rsa.export({ format: 'jwk' }), kid: 'k-rsa2048', alg: 'RS256', use: 'sig' } as Record<string, unknown>;
  const { publicKey: rsa3072 } = generateKeyPairSync('rsa', { modulusLength: 3072 });
  const rsa3072jwk = { ...rsa3072.export({ format: 'jwk' }), kid: 'k-rsa3072', alg: 'RS256', use: 'sig' } as Record<string, unknown>;
  const md = { id_token_signing_alg_values_supported: ['ML-DSA-65'] };

  // AKP alone fails (no classical fallback).
  await assert.rejects(checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [akp] }, require_classical_fallback: true })), /no usable classical fallback key/);
  // AKP + RSA-2048 fails (below 3072).
  await assert.rejects(checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [akp, rsa2048] }, require_classical_fallback: true })), /no usable classical fallback key/);
  // AKP + keyed ES384 P-384 passes.
  const okEs384 = await checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [akp, goodEs384] }, require_classical_fallback: true }));
  assert.equal(okEs384.status, 200);
  // AKP + RSA-3072 passes (the OR arm).
  const okRsa = await checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [akp, rsa3072jwk] }, require_classical_fallback: true }));
  assert.equal(okRsa.status, 200);
  // A non-boolean value fails closed.
  await assert.rejects(checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [akp, goodEs384] }, require_classical_fallback: 'yes' })), /require_classical_fallback must be boolean true/);
});

test('require_classical_fallback permits an omitted alg on RSA but rejects non-signing algs', async () => {
  const md = { id_token_signing_alg_values_supported: ['ML-DSA-65'] };
  const { publicKey } = generateKeyPairSync('ml-dsa-65');
  const akp = { ...publicKey.export({ format: 'jwk' }), kid: 'k-pq', use: 'sig' } as Record<string, unknown>;
  const { publicKey: rsa } = generateKeyPairSync('rsa', { modulusLength: 3072 });
  const base = rsa.export({ format: 'jwk' }) as { n: string; e: string };
  // A keyed RSA-3072 key carrying only an encryption alg is not a usable
  // signing fallback (asymmetric sibling of the ES384 arm's alg==alt rejection).
  const rsaOaep = { ...base, kid: 'k-enc', alg: 'RSA-OAEP', use: 'sig' } as Record<string, unknown>;
  await assert.rejects(checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [akp, rsaOaep] }, require_classical_fallback: true })), /no usable classical fallback key/);
  // A symmetric/unknown alg is likewise rejected.
  const rsaHs = { ...base, kid: 'k-hs', alg: 'HS256', use: 'sig' } as Record<string, unknown>;
  await assert.rejects(checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [akp, rsaHs] }, require_classical_fallback: true })), /no usable classical fallback key/);
  // A keyed RSA-3072 with use: sig and algs RS256/PS256 (signing algs) passes.
  const rsaRs = { ...base, kid: 'k-rs', alg: 'RS256', use: 'sig' } as Record<string, unknown>;
  const ok = await checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [akp, rsaRs] }, require_classical_fallback: true }));
  assert.equal(ok.status, 200);
  // A keyed RSA-3072 with `alg` omitted (RFC 7517 section 4.4 OPTIONAL for
  // generic classical JWKs) is still a usable signing fallback, mirroring how
  // keyCompatibleWithAlg permits an absent alg.
  const rsaNoAlg = { ...base, kid: 'k-noalg', use: 'sig' } as Record<string, unknown>;
  const okOmitted = await checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [akp, rsaNoAlg] }, require_classical_fallback: true }));
  assert.equal(okOmitted.status, 200);
});

test('require_classical_fallback reports the descriptive JWKS error instead of crashing on a missing keys array', async () => {
  const md = { id_token_signing_alg_values_supported: ['RS256'] };
  // A JWKS that resolves to an object without a keys array must surface the
  // "JWKS is missing or has no keys array" diagnostic, not a TypeError from
  // `.keys.some` in the fallback check.
  await assert.rejects(
    checkAlgJwks(helperCtx({ metadata: md, jwks: { nokeys: true }, require_classical_fallback: true })),
    /JWKS is missing or has no keys array/,
  );
  // An empty keys array surfaces the parallel empty-JWKS diagnostic.
  await assert.rejects(
    checkAlgJwks(helperCtx({ metadata: md, jwks: { keys: [] }, require_classical_fallback: true })),
    /JWKS has no keys/,
  );
});
