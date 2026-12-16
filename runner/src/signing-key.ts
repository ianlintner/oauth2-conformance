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

import { createPrivateKey, generateKeyPairSync, sign, type KeyObject, webcrypto } from 'node:crypto';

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