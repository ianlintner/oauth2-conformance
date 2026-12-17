/**
 * Shared ephemeral signing-key material for runner-side JWT signing helpers
 * (ES256, RS256, and RFC 9964 ML-DSA-* / `kty: AKP`).
 *
 * `client-assertion` (RFC 7523 private_key_jwt) and `request-object` (RFC 9101
 * JAR) sign a compact JWT and embed the public JWK in the `jwk` header param,
 * also returning it in the helper body so a scenario can publish it to the SUT.
 *
 * Keys are generated per-run and keyed by `kid` in a run-wide store passed as
 * `HelperContext.signingKeys`. That store is SEPARATE from scenario `scope`:
 * private key material must never enter scope/diffs/reports. A stable `kid`
 * names one slot so a scenario reuses the same key with a fresh `jti` each step.
 */

import { constants, createPrivateKey, generateKeyPairSync, sign, type KeyObject, webcrypto } from 'node:crypto';
import type { ClientSigningKeyConfig } from './sut-runtime.js';

export interface SigningKey {
  /** Signing private key; never returned in helper output. */
  privateKey: KeyObject;
  /** Public JWK subset safe to publish (EC: kty/crv/x/y; RSA: kty/n/e; AKP: kty/alg/pub, never priv/d). */
  publicJwk: Record<string, string>;
  /** Effective JWS alg for this key: declared --sut-config alg if present, else defaultAlgForKey(publicJwk). */
  alg: string;
}

/** Effective signing algorithm for a loaded key: declared config alg wins, else the kty/crv default. */
function effectiveAlg(publicJwk: Record<string, string>, declared?: string): string {
  return declared ?? defaultAlgForKey(publicJwk);
}

export function loadSigningKey(store: Map<string, string>, kid: string): SigningKey {
  const slot = `__signing_key:${kid}`;
  let stored = store.get(slot);
  if (stored === undefined) {
    // Prefer a configured client key for this kid (EC private half from
    // --sut-config clientKeys) so helpers sign with the registered key; any
    // validated EC curve is accepted and the effective alg is the declared
    // `alg` (when present) else the curve default (e.g. `alg: ES384` -> ES384).
    const configured = loadConfiguredClientKey(store, kid);
    if (configured !== undefined && configured.publicJwk.kty === 'EC') {
      return { privateKey: configured.privateKey, publicJwk: configured.publicJwk, alg: effectiveAlg(configured.publicJwk, configured.alg) };
    }
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    stored = JSON.stringify(privateKey.export({ format: 'jwk' }));
    store.set(slot, stored);
  }
  const privateJwk = JSON.parse(stored) as webcrypto.JsonWebKey;
  const { kty, crv, x, y } = privateJwk;
  const publicJwk: Record<string, string> = { kty: kty ?? '', crv: crv ?? '', x: x ?? '', y: y ?? '' };
  return {
    privateKey: createPrivateKey({ key: privateJwk, format: 'jwk' }),
    publicJwk,
    alg: defaultAlgForKey(publicJwk),
  };
}

export function b64url(value: string | Buffer): string {
  return Buffer.from(value).toString('base64url');
}

/** Sign a signing input with the given private key, ES256 (IEEE P-1363). */
export function signEs256(privateKey: KeyObject, signingInput: string): string {
  return b64url(sign('sha256', Buffer.from(signingInput), { key: privateKey, dsaEncoding: 'ieee-p1363' }));
}

/** Load a configured client key of ANY family (EC/RSA/AKP) for `kid`, else fall back to a fresh ephemeral EC P-256/ES256 key (request-object has no `key_kty` selector). */
export function loadJarSigningKey(store: Map<string, string>, kid: string): SigningKey {
  const configured = loadConfiguredClientKey(store, kid);
  if (configured !== undefined) {
    return { privateKey: configured.privateKey, publicJwk: configured.publicJwk, alg: effectiveAlg(configured.publicJwk, configured.alg) };
  }
  return loadSigningKey(store, kid);
}

/** Load (or create) an ephemeral RSA-2048 test key for a named slot; runner-side only (SUT key policy §2d does not apply to client keys). */
export function loadRsaSigningKey(store: Map<string, string>, kid: string): SigningKey {
  const slot = `__rsa_signing_key:${kid}`;
  let stored = store.get(slot);
  if (stored === undefined) {
    // Prefer a configured RSA client key for this kid (preloaded from
    // --sut-config clientKeys) so the negative-control RSA key is the one the
    // SUT has (or has not) registered, not a fresh ephemeral one.
    const configured = loadConfiguredClientKey(store, kid);
    if (configured !== undefined && configured.publicJwk.kty === 'RSA') {
      return { privateKey: configured.privateKey, publicJwk: configured.publicJwk, alg: effectiveAlg(configured.publicJwk, configured.alg) };
    }
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    stored = JSON.stringify(privateKey.export({ format: 'jwk' }));
    store.set(slot, stored);
  }
  const privateJwk = JSON.parse(stored) as webcrypto.JsonWebKey;
  const { kty, n, e } = privateJwk;
  const publicJwk: Record<string, string> = { kty: kty ?? '', n: n ?? '', e: e ?? '' };
  return {
    privateKey: createPrivateKey({ key: privateJwk, format: 'jwk' }),
    publicJwk,
    alg: defaultAlgForKey(publicJwk),
  };
}

/** Sign a signing input with the given RSA private key (RS256). */
export function signRs256(privateKey: KeyObject, signingInput: string): string {
  return b64url(sign('sha256', Buffer.from(signingInput), { key: privateKey }));
}

/** Load (or create) an ephemeral ML-DSA test key for a named slot; the public JWK is strictly `{ kty: 'AKP', alg, pub }` (RFC 9964: the `priv` seed MUST NOT appear in a public key). */
export function loadMlDsaSigningKey(store: Map<string, string>, kid: string, alg: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' = 'ML-DSA-65'): SigningKey {
  const slot = `__mldsa_signing_key:${alg}:${kid}`;
  let stored = store.get(slot);
  if (stored === undefined) {
    const { privateKey } = generateKeyPairSync(alg.toLowerCase() as 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87');
    stored = JSON.stringify(privateKey.export({ format: 'jwk' }));
    store.set(slot, stored);
  }
  const privateJwk = JSON.parse(stored) as webcrypto.JsonWebKey & { pub?: string };
  const privateKey = createPrivateKey({ key: privateJwk, format: 'jwk' });
  return {
    privateKey,
    // The public JWK is a strict {kty, alg, pub} subset: `priv` (the FIPS 204
    // seed) is private key material and must never be published.
    publicJwk: { kty: 'AKP', alg, pub: privateJwk.pub ?? '' },
    alg,
  };
}

/** Sign a signing input with the given ML-DSA private key (`sign(null, ...)`). */
export function signMlDsa(privateKey: KeyObject, signingInput: string): string {
  return b64url(sign(null, Buffer.from(signingInput), privateKey));
}

const CLIENT_KEY_PREFIX = '__client_key:';

/** Default JWS alg for a public JWK (used when no alg is declared in --sut-config). */
export function defaultAlgForKey(publicJwk: Record<string, string>): string {
  if (publicJwk.kty === 'EC') {
    if (publicJwk.crv === 'P-256') return 'ES256';
    if (publicJwk.crv === 'P-384') return 'ES384';
    if (publicJwk.crv === 'P-521') return 'ES512';
  }
  if (publicJwk.kty === 'RSA') return 'RS256';
  if (publicJwk.kty === 'AKP') {
    if (publicJwk.alg !== undefined && publicJwk.alg !== '') return publicJwk.alg;
    throw new Error('defaultAlgForKey: AKP key is missing its alg');
  }
  throw new Error(`defaultAlgForKey: unsupported key type ${publicJwk.kty ?? '<missing kty>'}`);
}

/** Whether `alg` can sign with the given public key type/curve. */
export function isAlgCompatibleWithKey(alg: string, publicJwk: Record<string, string>): boolean {
  if (publicJwk.kty === 'EC') {
    return (alg === 'ES256' && publicJwk.crv === 'P-256') || (alg === 'ES384' && publicJwk.crv === 'P-384') || (alg === 'ES512' && publicJwk.crv === 'P-521');
  }
  if (publicJwk.kty === 'RSA') return ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'].includes(alg);
  return publicJwk.kty === 'AKP' && alg === publicJwk.alg;
}

/** Preload every configured client key into the run-wide store under `__client_key:${kid}` (private JWK + optional alg, never exposed). */
export function preloadClientKeys(store: Map<string, string>, clientKeys?: Record<string, ClientSigningKeyConfig>): void {
  if (clientKeys === undefined) return;
  for (const [kid, cfg] of Object.entries(clientKeys)) {
    const privateKey = createPrivateKey(cfg.keyPem);
    const privateJwk = privateKey.export({ format: 'jwk' }) as Record<string, string>;
    if (privateJwk.kty === 'AKP') privateJwk.alg = cfg.publicJwk.alg ?? '';
    store.set(`${CLIENT_KEY_PREFIX}${kid}`, JSON.stringify({ jwk: privateJwk, ...(cfg.alg !== undefined ? { alg: cfg.alg } : {}) }));
  }
}

export interface ConfiguredClientKey {
  privateKey: KeyObject;
  publicJwk: Record<string, string>;
  /** Declared --sut-config alg for this key, if the YAML supplied one (absent means derive from kty/crv). */
  alg?: string;
}

/** Reconstruct a configured client key for `kid` (public-only JWK, never d/p/q/dp/dq/qi/priv); undefined when not preloaded. */
export function loadConfiguredClientKey(store: Map<string, string>, kid: string): ConfiguredClientKey | undefined {
  const stored = store.get(`${CLIENT_KEY_PREFIX}${kid}`);
  if (stored === undefined) return undefined;
  const parsed = JSON.parse(stored) as { jwk: Record<string, string>; alg?: string };
  const { kty } = parsed.jwk;
  const privateKey = createPrivateKey({ key: parsed.jwk, format: 'jwk' });
  let publicJwk: Record<string, string>;
  if (kty === 'EC') {
    const { crv, x, y } = parsed.jwk;
    publicJwk = { kty: 'EC', crv: crv ?? '', x: x ?? '', y: y ?? '' };
  } else if (kty === 'RSA') {
    const { n, e } = parsed.jwk;
    publicJwk = { kty: 'RSA', n: n ?? '', e: e ?? '' };
  } else if (kty === 'AKP') {
    const { alg, pub } = parsed.jwk;
    publicJwk = { kty: 'AKP', alg: alg ?? '', pub: pub ?? '' };
  } else {
    throw new Error(`loadConfiguredClientKey: unsupported key type ${kty ?? '<missing kty>'}`);
  }
  return { privateKey, publicJwk, ...(parsed.alg !== undefined ? { alg: parsed.alg } : {}) };
}

/** Shorten a compact JWS signature by 16 decoded bytes (RFC 9964 Table 1 negative control). */
export function truncateSignature(signature: string): string {
  const raw = Buffer.from(signature, 'base64url');
  return raw.subarray(0, Math.max(1, raw.length - 16)).toString('base64url');
}

/** Sign a signing input with a client private key, selecting OpenSSL params by alg. */
export function signWithKey(privateKey: KeyObject, alg: string, signingInput: string): string {
  const data = Buffer.from(signingInput);
  if (alg === 'ES256' || alg === 'ES384' || alg === 'ES512') {
    const hash = alg === 'ES256' ? 'sha256' : alg === 'ES384' ? 'sha384' : 'sha512';
    return b64url(sign(hash, data, { key: privateKey, dsaEncoding: 'ieee-p1363' }));
  }
  if (alg === 'RS256' || alg === 'RS384' || alg === 'RS512') {
    const hash = alg === 'RS256' ? 'sha256' : alg === 'RS384' ? 'sha384' : 'sha512';
    return b64url(sign(hash, data, { key: privateKey }));
  }
  if (alg === 'PS256' || alg === 'PS384' || alg === 'PS512') {
    const hash = alg === 'PS256' ? 'sha256' : alg === 'PS384' ? 'sha384' : 'sha512';
    const hashBits = alg === 'PS256' ? 256 : alg === 'PS384' ? 384 : 512;
    return b64url(sign(hash, data, { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: hashBits / 8 }));
  }
  if (alg === 'ML-DSA-44' || alg === 'ML-DSA-65' || alg === 'ML-DSA-87') return b64url(sign(null, data, privateKey));
  throw new Error(`signWithKey: unsupported signing algorithm ${alg}`);
}
