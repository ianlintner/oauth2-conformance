/**
 * RFC 9449 DPoP proof signing helper (`use: dpop-proof`).
 *
 * Runner-only: DPoP is plain HTTP, so no SUT interface change is needed. The
 * helper signs a proof JWT and returns it as a synthetic response whose
 * body is `{ proof, jkt }`, so a scenario captures it with
 * `capture: { proof: body.proof }` and sends it in a `DPoP` header.
 *
 * `with` arguments (string values may use `{{var}}`):
 * - `htm`, `htu` (required unless in `omit`): the claims; set them wrong to
 *   test binding.
 * - `key` (default `default`): named ephemeral key; the same name reuses the
 *   key within a scenario, a different name yields a second key.
 * - `ath_token`: access token whose base64url SHA-256 becomes `ath`.
 * - `ath`, `nonce`, `jti`: literal claim overrides.
 * - `typ`: header typ override (default `dpop+jwt`).
 * - `alg`: signing family `ES256` / `ES384` / `RS256`. Any other value is a
 *   header-only override: the proof is still ES256-signed, but the caller's
 *   `alg` is emitted (legacy `HS256` header-confusion negative control).
 * - `tamper` (additive): `bad_sig`, `alg_none`, `hs256_with_pub`,
 *   `missing_jwk`. Takes precedence over `tamper_signature` / `alg` overrides.
 *   A tamper that changes the signing family must not also carry a different
 *   recognized `alg` family: that would fabricate a two-mutation algorithm
 *   mismatch and make a "single-mutation" negative claim dishonest. Legacy
 *   header-only overrides (`alg: HS256`) remain valid controls.
 * - `iat_offset`: seconds added to now (negative = stale/backdated proof).
 * - `omit`: claims to drop, from `htm`, `htu`, `iat`, `jti`.
 *
 * To replay a proof byte-for-byte, capture it once and reuse the variable; each
 * helper call signs with a fresh `jti` unless `jti` is given.
 */

import { createHash, createHmac, generateKeyPairSync, randomUUID, sign, type KeyObject, createPrivateKey, webcrypto } from 'node:crypto';
import { interpolate } from './scenario.js';
import type { HelperContext } from './runner.js';

const OMITTABLE = ['htm', 'htu', 'iat', 'jti'] as const;
const SIGNING_ALGS = ['ES256', 'ES384', 'RS256'] as const;
type SigningAlg = (typeof SIGNING_ALGS)[number];
const TAMPERS = ['bad_sig', 'alg_none', 'hs256_with_pub', 'missing_jwk'] as const;
type Tamper = (typeof TAMPERS)[number];

function b64url(value: string | Buffer): string {
  return Buffer.from(value).toString('base64url');
}

function str(context: HelperContext, name: string): string | undefined {
  const value = context.with[name];
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value === '') throw new Error(`dpop-proof: with.${name} must be a nonempty string`);
  return interpolate(value, context.scope);
}

function generate(alg: SigningAlg): KeyObject {
  if (alg === 'RS256') return generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  return generateKeyPairSync('ec', { namedCurve: alg === 'ES384' ? 'P-384' : 'P-256' }).privateKey;
}

function loadKey(context: HelperContext, name: string, alg: SigningAlg): { privateKey: KeyObject; privateJwk: webcrypto.JsonWebKey; publicJwk: Record<string, string> } {
  // DPoP keys MUST live in the run-wide signing-key store, never the scenario
  // `scope`: the scope is scenario-addressable and serialized into report
  // diffs, so a private JWK (`d`) stored there would leak on any failed
  // comparison. We publish only the public subset in the proof's `jwk` header.
  if (context.signingKeys === undefined) {
    throw new Error('dpop-proof: no runner signing-key store (HelperContext.signingKeys) is configured');
  }
  // The original ES256 slot is kept for full backward compatibility with
  // proofs signed in earlier scenarios (and with stable scenarios that reuse
  // the same named key across steps).
  const slot = alg === 'ES256' ? `__dpop_key:${name}` : `__dpop_key:${alg}:${name}`;
  let stored = context.signingKeys.get(slot);
  if (stored === undefined) {
    stored = JSON.stringify(generate(alg).export({ format: 'jwk' }));
    context.signingKeys.set(slot, stored);
  }
  const privateJwk = JSON.parse(stored) as webcrypto.JsonWebKey;
  const { kty, crv, x, y, n, e } = privateJwk;
  const publicJwk = kty === 'RSA'
    ? { kty: kty ?? '', n: n ?? '', e: e ?? '' }
    : { kty: kty ?? '', crv: crv ?? '', x: x ?? '', y: y ?? '' };
  return { privateKey: createPrivateKey({ key: privateJwk, format: 'jwk' }), privateJwk, publicJwk };
}

/** HS256-with-public-key confusion bytes, identical to forge-jwt's derivation. */
function publicKeyBytes(jwk: Record<string, string>): Buffer {
  if (jwk.n !== undefined && jwk.n !== '') return Buffer.from(jwk.n, 'base64url');
  return Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x ?? '', 'base64url'), Buffer.from(jwk.y ?? '', 'base64url')]);
}

export async function dpopProof(context: HelperContext): Promise<import('./compare.js').ActualResponse> {
  const omit = context.with.omit ?? [];
  if (!Array.isArray(omit) || omit.some((entry) => !(OMITTABLE as readonly unknown[]).includes(entry))) {
    throw new Error(`dpop-proof: with.omit entries must be among ${OMITTABLE.join(', ')}`);
  }
  // Validate `omit` before requiring the claims: missing-claim negatives must
  // not need dummy htm/htu values that would defeat the test.
  const omitted = omit as string[];
  const htm = str(context, 'htm');
  const htu = str(context, 'htu');
  if (htm === undefined && !omitted.includes('htm')) throw new Error('dpop-proof: with.htm is required');
  if (htu === undefined && !omitted.includes('htu')) throw new Error('dpop-proof: with.htu is required');
  const offset = context.with.iat_offset ?? 0;
  if (typeof offset !== 'number' || !Number.isFinite(offset)) throw new Error('dpop-proof: with.iat_offset must be a number');

  const algRaw = str(context, 'alg') ?? 'ES256';
  const alg: SigningAlg = (SIGNING_ALGS as readonly string[]).includes(algRaw) ? algRaw as SigningAlg : 'ES256';
  const tamperRaw = context.with.tamper;
  if (tamperRaw !== undefined && (typeof tamperRaw !== 'string' || !(TAMPERS as readonly string[]).includes(tamperRaw))) {
    throw new Error(`dpop-proof: with.tamper must be one of ${TAMPERS.join(', ')}`);
  }
  const tamper = tamperRaw as Tamper | undefined;
  // `hs256_with_pub` deliberately signs HMAC-SHA256, so allowing a caller to
  // also select RS256/ES384 would fabricate a two-mutation algorithm mismatch
  // (RSA jwk beside a 32-byte HMAC) and make a "single-mutation" claim
  // dishonest. The default ES256 family and legacy header-only overrides
  // (e.g. `alg: HS256`) remain valid confusion controls.
  if (tamper === 'hs256_with_pub' && (SIGNING_ALGS as readonly string[]).includes(algRaw) && alg !== 'ES256') {
    throw new Error(`dpop-proof: with.tamper hs256_with_pub cannot be combined with alg ${algRaw}; omit alg or use a header-only override`);
  }
  const { privateKey, privateJwk, publicJwk } = loadKey(context, str(context, 'key') ?? 'default', alg);
  const includePrivate = context.with.private_jwk === true;
  if (context.with.private_jwk !== undefined && typeof context.with.private_jwk !== 'boolean') {
    throw new Error('dpop-proof: with.private_jwk must be a boolean');
  }
  const header: Record<string, unknown> = {
    typ: str(context, 'typ') ?? 'dpop+jwt',
    alg: algRaw,
    jwk: includePrivate ? { ...publicJwk, d: privateJwk.d } : publicJwk,
  };

  const claims: Record<string, unknown> = {
    jti: str(context, 'jti') ?? randomUUID(),
    htm,
    htu,
    iat: Math.floor(Date.now() / 1000 + offset),
  };
  for (const name of omitted) delete claims[name];
  const athToken = str(context, 'ath_token');
  const ath = str(context, 'ath') ?? (athToken !== undefined ? createHash('sha256').update(athToken).digest('base64url') : undefined);
  if (ath !== undefined) claims.ath = ath;
  const nonce = str(context, 'nonce');
  if (nonce !== undefined) claims.nonce = nonce;

  if (tamper === 'missing_jwk') delete header.jwk;
  if (tamper === 'alg_none') header.alg = 'none';
  if (tamper === 'hs256_with_pub') header.alg = 'HS256';
  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  let signature: Buffer;
  if (tamper === 'alg_none') signature = Buffer.alloc(0);
  else if (tamper === 'hs256_with_pub') signature = createHmac('sha256', publicKeyBytes(publicJwk)).update(signingInput).digest();
  else {
    const algorithm = alg === 'RS256' ? 'sha256' : alg === 'ES384' ? 'sha384' : 'sha256';
    signature = sign(algorithm, Buffer.from(signingInput), alg === 'RS256'
      ? { key: privateKey }
      : { key: privateKey, dsaEncoding: 'ieee-p1363' });
  }
  if (tamper === 'bad_sig' || ((tamper === undefined || tamper === 'alg_none') && context.with.tamper_signature === true)) {
    signature = Buffer.from(signature);
    if (signature.length > 0) signature[0] = signature[0]! ^ 0x01;
    // `alg_none` normally emits an empty third segment. A caller that also
    // asks for a signature tamper must get a visibly corrupted signature,
    // not a silently ignored flag.
    else signature = Buffer.from([0xff]);
  } else if (tamper === undefined && context.with.tamper_signature !== undefined && context.with.tamper_signature !== false) {
    throw new Error('dpop-proof: with.tamper_signature must be a boolean');
  }

  // RFC 7638 thumbprint: required members in lexicographic order per key type.
  const canon = publicJwk.kty === 'RSA'
    ? { e: publicJwk.e, kty: publicJwk.kty, n: publicJwk.n }
    : { crv: publicJwk.crv, kty: publicJwk.kty, x: publicJwk.x, y: publicJwk.y };
  const jkt = createHash('sha256').update(JSON.stringify(canon)).digest('base64url');

  return { status: 200, headers: {}, body: { proof: `${signingInput}.${b64url(signature)}`, jkt } };
}
