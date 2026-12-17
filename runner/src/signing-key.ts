/**
 * Shared ephemeral signing-key material for runner-side JWT signing helpers
 * (ES256, RS256, and RFC 9964 ML-DSA-* / `kty: AKP`).
 *
 * Both `client-assertion` (RFC 7523 / private_key_jwt) and `request-object`
 * (RFC 9101 JAR) sign a compact JWT whose public key must be made available to
 * the SUT for verification: the helper embeds the public JWK in the JWT header
 * (an explicit `jwk` header parameter), and also returns it in the helper body
 * so a scenario can publish it (or a test-only `kid`) to the SUT out of band.
 *
 * Keys are generated per-run and keyed by a `kid` slot in a dedicated,
 * run-wide signing-key store that is passed to helpers as `HelperContext.signingKeys`.
 *
 * That store is deliberately SEPARATE from the scenario capture `scope`: the
 * scope is scenario-addressable and its values are serialized into report
 * diffs, so private key material must never live there. The signing-key store
 * is runner-owning only, is never exposed to scenario interpolation, capture,
 * or assertion, and its contents never reach a report. A scenario can reuse the
 * same key across multiple signing steps (a stable `kid` names one slot) while
 * still getting a fresh `jti` each time.
 */

import { constants, createPrivateKey, generateKeyPairSync, sign, type KeyObject, webcrypto } from 'node:crypto';
import type { ClientSigningKeyConfig } from './sut-runtime.js';

export interface SigningKey {
  /**
   * Signing private key (member name varies per key family: ES256 / RSA /
   * ML-DSA). Never returned in helper output.
   */
  privateKey: KeyObject;
  /**
   * Public JWK subset safe to publish. For EC: kty/crv/x/y only. For RSA:
   * kty/n/e only. For AKP (ML-DSA): kty/alg/pub only, never priv/d.
   */
  publicJwk: Record<string, string>;
}

export function loadSigningKey(store: Map<string, string>, kid: string): SigningKey {
  const slot = `__signing_key:${kid}`;
  let stored = store.get(slot);
  if (stored === undefined) {
    // Prefer a configured client key for this kid (an EC private half preloaded
    // from --sut-config clientKeys) so client-assertion / JAR helpers sign with
    // the registered key whose public half matches the seed jwks, instead of
    // minting a fresh ephemeral key the SUT has never registered. Any validated
    // EC curve (P-256/P-384/P-521) is accepted; the caller selects the signing
    // algorithm from the returned public key via defaultAlgForKey, so an
    // `alg: ES384` registered key is signed ES384, never hard-coded ES256.
    const configured = loadConfiguredClientKey(store, kid);
    if (configured !== undefined && configured.publicJwk.kty === 'EC') {
      return { privateKey: configured.privateKey, publicJwk: configured.publicJwk };
    }
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    stored = JSON.stringify(privateKey.export({ format: 'jwk' }));
    store.set(slot, stored);
  }
  const privateJwk = JSON.parse(stored) as webcrypto.JsonWebKey;
  const { kty, crv, x, y } = privateJwk;
  return {
    privateKey: createPrivateKey({ key: privateJwk, format: 'jwk' }),
    publicJwk: { kty: kty ?? '', crv: crv ?? '', x: x ?? '', y: y ?? '' },
  };
}

export function b64url(value: string | Buffer): string {
  return Buffer.from(value).toString('base64url');
}

/** Sign a signing input with the given private key, ES256 (IEEE P-1363). */
export function signEs256(privateKey: KeyObject, signingInput: string): string {
  return b64url(sign('sha256', Buffer.from(signingInput), { key: privateKey, dsaEncoding: 'ieee-p1363' }));
}

/**
 * Load (or create) an RSA test key for a named slot. Key material is ephemeral
 * and runner-side only; the public JWK subset is returned for the helper body.
 * 2048 bits is sufficient for a runner-side fixture — the SUT's own signing
 * keys' 3072-bit policy (contract section 2d) does not apply to client keys.
 */
export function loadRsaSigningKey(store: Map<string, string>, kid: string): SigningKey {
  const slot = `__rsa_signing_key:${kid}`;
  let stored = store.get(slot);
  if (stored === undefined) {
    // Prefer a configured RSA client key for this kid (preloaded from
    // --sut-config clientKeys) so the negative-control RSA key is the one the
    // SUT has (or has not) registered, not a fresh ephemeral one.
    const configured = loadConfiguredClientKey(store, kid);
    if (configured !== undefined && configured.publicJwk.kty === 'RSA') {
      return { privateKey: configured.privateKey, publicJwk: configured.publicJwk };
    }
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    stored = JSON.stringify(privateKey.export({ format: 'jwk' }));
    store.set(slot, stored);
  }
  const privateJwk = JSON.parse(stored) as webcrypto.JsonWebKey;
  const { kty, n, e } = privateJwk;
  return {
    privateKey: createPrivateKey({ key: privateJwk, format: 'jwk' }),
    publicJwk: { kty: kty ?? '', n: n ?? '', e: e ?? '' },
  };
}

/** Sign a signing input with the given RSA private key (RS256). */
export function signRs256(privateKey: KeyObject, signingInput: string): string {
  return b64url(sign('sha256', Buffer.from(signingInput), { key: privateKey }));
}

/**
 * Load (or create) an ML-DSA test key for a named slot. Key material is
 * ephemeral and runner-side only; the public JWK subset is returned for the
 * helper body, strictly as `{ kty: 'AKP', alg, pub }` (RFC 9964: the `priv`
 * seed MUST NOT appear in a public key).
 */
export function loadMlDsaSigningKey(
  store: Map<string, string>,
  kid: string,
  alg: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' = 'ML-DSA-65',
): SigningKey {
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

/** Reconstruct a configured client key for `kid`, returning the private KeyObject plus a public-only JWK (never d/p/q/dp/dq/qi/priv); undefined when not preloaded. */
export function loadConfiguredClientKey(store: Map<string, string>, kid: string): (SigningKey & { alg?: string }) | undefined {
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
