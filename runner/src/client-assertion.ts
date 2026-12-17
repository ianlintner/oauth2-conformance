/**
 * RFC 7523 / private_key_jwt client-assertion signing helper (`use: client-assertion`).
 *
 * Signs a compact JWT and returns `{ assertion, kid, jwk }`. With the default
 * `embed_jwk: false` only `kid` appears in the protected header, so a strict
 * RFC 8725 §3.10 SUT can verify against the client's registered `jwks`; the
 * public JWK is still returned in the helper body (never private material).
 *
 * Shared key-lookup/signing contract (Steps A/B) lives here and is exported for
 * `request-object`; both helpers behave identically for the same `with` args:
 * - `kid`: named key (default `client-assertion`). A preloaded `--sut-config
 *   clientKeys` entry is preferred; otherwise an ephemeral key is minted.
 * - `ephemeral` / `require_configured`: explicit boolean key-selection modes.
 * - `key_kty`: `EC` | `RSA` | `AKP`; mismatch with a configured key falls back
 *   to an ephemeral key of the requested type unless `require_configured`.
 * - `alg`: header alg override; may deliberately mismatch the signing alg.
 * - `embed_jwk`: opt-in `jwk` protected-header injection (default false).
 * - `tamper`: `bad_sig`, `alg_none`, `wrong_sig_length`.
 * - `omit`: claims to drop, from `iss`, `sub`, `aud`, `exp`, `jti`, `iat`, `kid`.
 */
import { createPrivateKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import { interpolate } from './scenario.js';
import {
  b64url, defaultAlgForKey, isAlgCompatibleWithKey, loadConfiguredClientKey, loadMlDsaSigningKey,
  signWithKey, truncateSignature, type SigningKey,
} from './signing-key.js';
import type { HelperContext } from './runner.js';

export const OMITTABLE = ['iss', 'sub', 'aud', 'exp', 'jti', 'iat', 'kid'] as const;
const TAMPER = ['bad_sig', 'alg_none', 'wrong_sig_length'] as const;
const KEY_KTYS = ['EC', 'RSA', 'AKP'] as const;
const ML_DSA_ALGS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;

export function str(context: HelperContext, name: string): string | undefined {
  const value = context.with[name];
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value === '') throw new Error(`with.${name} must be a nonempty string`);
  return interpolate(value, context.scope);
}

function bool(context: HelperContext, name: string, helper: string): boolean | undefined {
  const value = context.with[name];
  if (value === undefined) return undefined;
  if (typeof value !== 'boolean') throw new Error(`${helper}: with.${name} must be a boolean`);
  return value;
}

export interface SigningSelection { key: SigningKey; headerAlg: string; signingAlg: string }

/** Steps A+B: fail-closed key selection + header/signing alg split, shared with request-object. */
export function selectSigningKey(
  store: Map<string, string>, helper: string, kid: string, context: HelperContext, tamper: string | undefined,
): SigningSelection {
  const with_ = context.with;
  const keyKty = with_.key_kty;
  if (keyKty !== undefined && !(KEY_KTYS as readonly unknown[]).includes(keyKty)) {
    throw new Error(`${helper}: with.key_kty must be one of ${KEY_KTYS.join(', ')}`);
  }
  const alg = str(context, 'alg');
  const ephemeral = bool(context, 'ephemeral', helper) ?? false;
  const requireConfigured = bool(context, 'require_configured', helper) ?? false;
  if (ephemeral && requireConfigured) throw new Error(`${helper}: with.ephemeral and with.require_configured cannot both be true`);
  // AKP fail-closed pre-check runs BEFORE lookup/fallback, whatever the tamper.
  if (keyKty === 'AKP' && alg !== undefined && alg !== 'none' && !(ML_DSA_ALGS as readonly string[]).includes(alg)) {
    throw new Error(`${helper}: with.alg for key_kty AKP must be one of ${ML_DSA_ALGS.join(', ')}`);
  }
  let configured;
  if (!ephemeral) {
    const candidate = loadConfiguredClientKey(store, kid);
    if (candidate !== undefined && (keyKty === undefined || keyKty === candidate.publicJwk.kty)) configured = candidate;
  }
  if (requireConfigured && configured === undefined) {
    throw new Error(`${helper}: configured client key '${kid}' not found or key_kty mismatch`);
  }
  const kty = (keyKty as string | undefined) ?? configured?.publicJwk.kty ?? 'EC';
  let key: SigningKey;
  if (configured !== undefined) {
    key = { privateKey: configured.privateKey, publicJwk: configured.publicJwk, alg: configured.alg ?? defaultAlgForKey(configured.publicJwk) };
  } else if (kty === 'RSA') {
    const slot = `__rsa_signing_key:${kid}`;
    let stored = store.get(slot);
    if (stored === undefined) {
      stored = JSON.stringify(generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'jwk' }));
      store.set(slot, stored);
    }
    key = ephemeralRsa(JSON.parse(stored) as Record<string, unknown>);
  } else if (kty === 'AKP') {
    const mldsa = alg !== undefined && (ML_DSA_ALGS as readonly string[]).includes(alg) ? alg as typeof ML_DSA_ALGS[number] : 'ML-DSA-65';
    key = loadMlDsaSigningKey(store, kid, mldsa);
  } else {
    const slot = `__signing_key:${kid}`;
    let stored = store.get(slot);
    if (stored === undefined) {
      stored = JSON.stringify(generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }));
      store.set(slot, stored);
    }
    key = ephemeralEc(JSON.parse(stored) as Record<string, unknown>);
  }
  const headerAlg = tamper === 'alg_none' ? 'none' : (alg ?? key.alg);
  if (key.publicJwk.kty === 'AKP' && headerAlg !== 'none' && !isAlgCompatibleWithKey(headerAlg, key.publicJwk)) {
    if (!(ML_DSA_ALGS as readonly string[]).includes(headerAlg)) {
      throw new Error(`${helper}: with.alg for key_kty AKP must be one of ${ML_DSA_ALGS.join(', ')}`);
    }
    throw new Error(`${helper}: with.alg ${headerAlg} does not match the configured AKP key's ${key.publicJwk.alg}`);
  }
  let signingAlg: string;
  if (headerAlg === 'none' || (keyKty !== undefined && !isAlgCompatibleWithKey(headerAlg, key.publicJwk))) {
    signingAlg = defaultAlgForKey(key.publicJwk);
  } else if (isAlgCompatibleWithKey(headerAlg, key.publicJwk)) {
    signingAlg = headerAlg;
  } else {
    throw new Error(`${helper}: alg ${headerAlg} is incompatible with ${key.publicJwk.kty} key`);
  }
  return { key, headerAlg, signingAlg };
}

function ephemeralRsa(jwk: Record<string, unknown>): SigningKey {
  const privateKey = createPrivateKey({ key: jwk, format: 'jwk' });
  const publicJwk = { kty: 'RSA', n: String(jwk.n ?? ''), e: String(jwk.e ?? '') };
  return { privateKey, publicJwk, alg: 'RS256' };
}

function ephemeralEc(jwk: Record<string, unknown>): SigningKey {
  const privateKey = createPrivateKey({ key: jwk, format: 'jwk' });
  const publicJwk = { kty: 'EC', crv: String(jwk.crv ?? ''), x: String(jwk.x ?? ''), y: String(jwk.y ?? '') };
  return { privateKey, publicJwk, alg: defaultAlgForKey(publicJwk) };
}

export function boolEmbed(context: HelperContext, helper: string): boolean {
  return bool(context, 'embed_jwk', helper) ?? false;
}

/** Build a protected JWS header under the shared RFC 8725 §3.10 contract. */
export function signingHeader(headerAlg: string, keyPublicJwk: Record<string, string>, kid: string, embedJwk: boolean, typ: string, omit: string[]): Record<string, unknown> {
  const header: Record<string, unknown> = { typ, alg: headerAlg };
  if (!omit.includes('kid')) header.kid = kid;
  if (embedJwk && headerAlg !== 'none') header.jwk = keyPublicJwk;
  return header;
}

export async function clientAssertion(context: HelperContext): Promise<import('./compare.js').ActualResponse> {
  const with_ = context.with;
  const helper = 'client-assertion';
  const store = context.signingKeys;
  if (store === undefined) throw new Error(`${helper}: no runner signing-key store (HelperContext.signingKeys) is configured`);
  const omit = with_.omit ?? [];
  if (!Array.isArray(omit) || omit.some((entry) => !(OMITTABLE as readonly unknown[]).includes(entry))) {
    throw new Error(`${helper}: with.omit entries must be among ${OMITTABLE.join(', ')}`);
  }
  const tamper = with_.tamper;
  if (tamper !== undefined && !(TAMPER as readonly unknown[]).includes(tamper)) {
    throw new Error(`${helper}: with.tamper must be one of ${TAMPER.join(', ')}`);
  }
  const kid = str(context, 'kid') ?? 'client-assertion';
  const exp = with_.exp;
  if (exp !== undefined && (typeof exp !== 'number' || !Number.isFinite(exp))) {
    throw new Error(`${helper}: with.exp must be a number (seconds from now)`);
  }
  const { key, headerAlg, signingAlg } = selectSigningKey(store, helper, kid, context, tamper as string | undefined);
  const embedJwk = boolEmbed(context, helper);
  const typ = str(context, 'typ') ?? 'JWT';
  const header = signingHeader(headerAlg, key.publicJwk, kid, embedJwk, typ, omit as string[]);
  const now = Math.floor(Date.now() / 1000);
  const claims: Record<string, unknown> = {
    iss: str(context, 'iss'), sub: str(context, 'sub'), aud: str(context, 'aud'),
    iat: now, jti: str(context, 'jti') ?? randomUUID(),
  };
  if (exp !== undefined) claims.exp = Math.floor(now + exp);
  for (const name of omit as string[]) delete claims[name];

  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  let signature = signWithKey(key.privateKey, signingAlg, signingInput);
  if (tamper === 'alg_none' || headerAlg === 'none') return { status: 200, headers: {}, body: { assertion: `${signingInput}.`, kid, jwk: key.publicJwk } };
  if (tamper === 'bad_sig') signature = signature.startsWith('A') ? `B${signature.slice(1)}` : `A${signature.slice(1)}`;
  if (tamper === 'wrong_sig_length') signature = truncateSignature(signature);
  return { status: 200, headers: {}, body: { assertion: `${signingInput}.${signature}`, kid, jwk: key.publicJwk } };
}
