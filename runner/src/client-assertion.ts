/**
 * RFC 7523 / private_key_jwt client-assertion signing helper (`use: client-assertion`).
 *
 * Signs a client-assertion JWT (grant and client-auth forms) and returns it as a
 * synthetic response `{ assertion, kid, jwk }`, mirroring the `dpop-proof`
 * helper's capture pattern. A scenario captures `body.assertion` and sends it as
 * the `assertion` (grant form) or `client_assertion` (client-auth form) parameter,
 * and can also read `body.jwk`/`body.kid` to publish the public key via a seeded
 * client `jwks` entry.
 *
 * `with` arguments (string values may use `{{var}}`):
 * - `iss`, `sub`, `aud` (defaults to issuer from scratch): the claims.
 * - `kid` (default `client-assertion`): named ephemeral key; reuse the name to
 *   keep the same key, a new name for a wrong-key test.
 * - `exp`: seconds-from-now override; when absent, `exp` is omitted (so an
 *   `omit`/missing-exp negative case is expressible). `iat` is always present.
 * - `jti`: literal override; otherwise a fresh random UUID each call.
 * - `alg`: header alg override (default `ES256`).
 * - `key_kty`: `EC` (default), `RSA`, or `AKP`: the actual key type used to
 *   sign. With `alg: ES256, key_kty: RSA` the header deliberately disagrees
 *   with the JWK's key type, for the `ALG-VERIFY-alg-kty-mismatch-rejected`
 *   negative. `key_kty: AKP` requires a `with.alg` in `ML-DSA-44/65/87`
 *   (default `ML-DSA-65`). The returned `jwk` always carries the public side
 *   of the signing key (never private material).
 * - `tamper`: `bad_sig` (flip the signature), `alg_none` (alg:none, empty
 *   sig), or `wrong_sig_length` (shorten the decoded signature bytes while
 *   keeping a well-formed JWS, for the ML-DSA negative).
 * - `omit`: claims to drop, from `iss`, `sub`, `aud`, `exp`, `jti`, `iat`.
 */

import { randomUUID } from 'node:crypto';
import { interpolate } from './scenario.js';
import { b64url, loadMlDsaSigningKey, loadRsaSigningKey, loadSigningKey, signWithKey } from './signing-key.js';
import type { HelperContext } from './runner.js';

const OMITTABLE = ['iss', 'sub', 'aud', 'exp', 'jti', 'iat'] as const;
const TAMPER = ['bad_sig', 'alg_none', 'wrong_sig_length'] as const;
const KEY_KTYS = ['EC', 'RSA', 'AKP'] as const;
const ML_DSA_ALGS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;

function str(context: HelperContext, name: string): string | undefined {
  const value = context.with[name];
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value === '') throw new Error(`client-assertion: with.${name} must be a nonempty string`);
  return interpolate(value, context.scope);
}

/** Fail closed when the run-wide signing-key store is absent (unit contexts must supply it). */
function failKeyStore(): Map<string, string> {
  throw new Error('client-assertion: no runner signing-key store (HelperContext.signingKeys) is configured');
}

export async function clientAssertion(context: HelperContext): Promise<import('./compare.js').ActualResponse> {
  const with_ = context.with;
  const omit = with_.omit ?? [];
  if (!Array.isArray(omit) || omit.some((entry) => !(OMITTABLE as readonly unknown[]).includes(entry))) {
    throw new Error(`client-assertion: with.omit entries must be among ${OMITTABLE.join(', ')}`);
  }
  const tamper = with_.tamper;
  if (tamper !== undefined && !(TAMPER as readonly unknown[]).includes(tamper)) {
    throw new Error(`client-assertion: with.tamper must be one of ${TAMPER.join(', ')}`);
  }

  const kid = str(context, 'kid') ?? 'client-assertion';
  const keyKty = with_.key_kty ?? 'EC';
  if (!(KEY_KTYS as readonly unknown[]).includes(keyKty)) {
    throw new Error(`client-assertion: with.key_kty must be one of ${KEY_KTYS.join(', ')}`);
  }
  // `with.alg` is an explicit header override (a deliberate negative-control
  // mismatch like `alg: ES256, key_kty: RSA`); when absent the header alg must
  // equal the key's effective alg so the emitted JWS is internally consistent.
  const explicitAlg = str(context, 'alg');
  if (keyKty === 'AKP' && explicitAlg !== undefined && !(ML_DSA_ALGS as readonly string[]).includes(explicitAlg)) {
    throw new Error(`client-assertion: with.alg for key_kty AKP must be one of ${ML_DSA_ALGS.join(', ')}`);
  }
  const { privateKey, publicJwk, alg: effectiveAlg } = keyKty === 'RSA'
    ? loadRsaSigningKey(context.signingKeys ?? failKeyStore(), kid)
    : keyKty === 'AKP'
      ? loadMlDsaSigningKey(context.signingKeys ?? failKeyStore(), kid, (explicitAlg as 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87') ?? 'ML-DSA-65')
      : loadSigningKey(context.signingKeys ?? failKeyStore(), kid);

  const exp = with_.exp;
  if (exp !== undefined && (typeof exp !== 'number' || !Number.isFinite(exp))) {
    throw new Error('client-assertion: with.exp must be a number (seconds from now)');
  }

  // The header claims the caller's explicit alg when supplied, otherwise the
  // key's effective alg; the signature is always computed with the effective
  // alg (the algorithm the key actually supports), so the positive path is
  // internally consistent while a deliberate `with.alg` mismatch stays broken
  // (header disagrees with the key) exactly as the negative control requires.
  const headerAlg = explicitAlg ?? effectiveAlg;
  const header: Record<string, unknown> = { typ: str(context, 'typ') ?? 'JWT', alg: headerAlg, jwk: publicJwk };
  const claims: Record<string, unknown> = {
    iss: str(context, 'iss'),
    sub: str(context, 'sub'),
    aud: str(context, 'aud'),
    iat: Math.floor(Date.now() / 1000),
    jti: str(context, 'jti') ?? randomUUID(),
  };
  if (exp !== undefined) claims.exp = Math.floor(Date.now() / 1000 + exp);
  for (const name of omit as string[]) delete claims[name];

  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  let signature = signWithKey(privateKey, effectiveAlg, signingInput);
  if (tamper === 'alg_none') {
    header.alg = 'none';
    delete header.jwk;
    const noneInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
    return { status: 200, headers: {}, body: { assertion: `${noneInput}.`, kid, jwk: publicJwk } };
  }
  if (tamper === 'bad_sig') signature = signature.startsWith('A') ? `B${signature.slice(1)}` : `A${signature.slice(1)}`;
  if (tamper === 'wrong_sig_length') {
    // Decode the signature, drop 16 decoded bytes (keeping at least one), and
    // re-encode: a sig that is structurally mis-sized fails the verify-jws
    // Table 1 length check on any key type.
    const raw = Buffer.from(signature, 'base64url');
    signature = raw.subarray(0, Math.max(1, raw.length - 16)).toString('base64url');
  }

  return { status: 200, headers: {}, body: { assertion: `${signingInput}.${signature}`, kid, jwk: publicJwk } };
}