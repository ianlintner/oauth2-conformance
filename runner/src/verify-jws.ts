/**
 * `verify-jws` step helper: verify a compact JWS (e.g. an RFC 9701
 * introspection response) against the issuer's published JWKS.
 *
 * Fails closed: every failure throws an Error, so a scenario using this step
 * can never pass vacuously. `alg: none` and symmetric (HS*) algorithms are
 * rejected explicitly — a public JWKS cannot verify a shared-key MAC.
 *
 * with: token (supports {{var}}), jwks_uri (relative path), expected_typ
 * (default token-introspection+jwt; matched case-insensitively with an
 * optional application/ prefix per RFC 7515 4.1.9), algs (allow-list, default
 * asymmetric families), require_kid (default false).
 */
import { constants, createPublicKey, verify, type JsonWebKeyInput, type KeyObject } from 'node:crypto';
import type { ActualResponse } from './compare.js';
import { base64urlDecode, decodeBase64urlStrict } from './jwt.js';
import type { HelperContext } from './runner.js';
import { interpolate } from './scenario.js';

const DEFAULT_ALGS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
const DEFAULT_TYP = 'token-introspection+jwt';

interface AlgSpec {
  kty: string;
  hash: string | null;
  padding?: 'pss';
  ec?: { crv: string; size: number };
  /** RFC 9964 ML-DSA: fixed encoded pub/sig sizes (Table 1). */
  akp?: { pubBytes: number; sigBytes: number };
}

const ALGS: Record<string, AlgSpec> = {
  RS256: { kty: 'RSA', hash: 'sha256' }, RS384: { kty: 'RSA', hash: 'sha384' }, RS512: { kty: 'RSA', hash: 'sha512' },
  PS256: { kty: 'RSA', hash: 'sha256', padding: 'pss' }, PS384: { kty: 'RSA', hash: 'sha384', padding: 'pss' }, PS512: { kty: 'RSA', hash: 'sha512', padding: 'pss' },
  ES256: { kty: 'EC', hash: 'sha256', ec: { crv: 'P-256', size: 64 } },
  ES384: { kty: 'EC', hash: 'sha384', ec: { crv: 'P-384', size: 96 } },
  ES512: { kty: 'EC', hash: 'sha512', ec: { crv: 'P-521', size: 132 } },
  EdDSA: { kty: 'OKP', hash: null },
  'ML-DSA-44': { kty: 'AKP', hash: null, akp: { pubBytes: 1312, sigBytes: 2420 } },
  'ML-DSA-65': { kty: 'AKP', hash: null, akp: { pubBytes: 1952, sigBytes: 3309 } },
  'ML-DSA-87': { kty: 'AKP', hash: null, akp: { pubBytes: 2592, sigBytes: 4627 } },
};

function fail(message: string): never {
  throw new Error(`verify-jws: ${message}`);
}

/**
 * RFC 7515 section 4.1.9: `typ` is a media type, so comparison is
 * case-insensitive and the `application/` prefix may be present or omitted.
 * Normalize both the header value and `with.expected_typ` so a stable scenario
 * never encodes one port's chosen spelling as the contract.
 */
function normalizeTyp(value: unknown, label: string): string {
  if (typeof value !== 'string' || value === '') fail(`${label} must be a nonempty string`);
  return value.toLowerCase().replace(/^application\//, '');
}

function parseSegment(segment: string, name: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(base64urlDecode(segment));
  } catch {
    fail(`${name} segment is not valid base64url JSON`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) fail(`${name} segment is not a JSON object`);
  return parsed as Record<string, unknown>;
}

async function fetchJwks(context: HelperContext, uri: string): Promise<Record<string, unknown>[]> {
  if (!uri.startsWith('/') || uri.startsWith('//') || /^[a-z][a-z0-9+.-]*:/i.test(uri)) {
    fail('with.jwks_uri must be a relative path such as /.well-known/jwks.json (absolute URLs are rejected)');
  }
  const response = await context.send({ method: 'GET', url: uri, headers: { accept: 'application/json' } });
  if (response.status !== 200) fail(`JWKS fetch failed: ${uri} returned HTTP ${response.status}`);
  const body = response.body as { keys?: unknown } | undefined;
  if (body === undefined || body === null || typeof body !== 'object' || !Array.isArray(body.keys)) {
    fail('JWKS response has no keys array');
  }
  return (body.keys as unknown[]).filter((k): k is Record<string, unknown> => k !== null && typeof k === 'object');
}

function compatible(jwk: Record<string, unknown>, alg: string, spec: AlgSpec): boolean {
  if (jwk.kty !== spec.kty) return false;
  if (typeof jwk.alg === 'string' && jwk.alg !== alg) return false;
  if (jwk.use !== undefined && jwk.use !== 'sig') return false;
  if (spec.ec !== undefined && jwk.crv !== spec.ec.crv) return false;
  if (spec.kty === 'OKP' && jwk.crv !== 'Ed25519' && jwk.crv !== 'Ed448') return false;
  if (spec.akp !== undefined) {
    // RFC 9964: `alg` is REQUIRED for every AKP key and MUST equal the alg
    // being verified (unlike the RFC 7517 OPTIONAL default for classical keys),
    // `pub` is REQUIRED with a fixed Table 1 encoded length in canonical
    // base64url, `use` must be `sig` (an AKP key is a signing key, mirroring
    // alg-agility.ts keyCompatibleWithAlg so the check-alg-jwks and verify-jws
    // paths agree on the same JWKS), and `priv`/`d` MUST NOT appear in a public
    // key. Requiring `jwk.alg === alg` here keeps an alg-less AKP from being
    // silently treated as compatible until crypto import (which would make a
    // keyed-JWKS lookup with a valid key plus an alg-less AKP spuriously
    // ambiguous).
    if (jwk.alg !== alg) return false;
    if (jwk.use !== 'sig') return false;
    if (typeof jwk.pub !== 'string') return false;
    if ((decodeBase64urlStrict(jwk.pub)?.length ?? -1) !== spec.akp.pubBytes) return false;
    if (jwk.priv !== undefined || jwk.d !== undefined) return false;
  }
  return true;
}

export async function verifyJws(context: HelperContext): Promise<ActualResponse> {
  const rawToken = context.with.token;
  if (typeof rawToken !== 'string' || rawToken === '') fail('with.token must be a nonempty string');
  let token: string;
  try {
    token = interpolate(rawToken, context.scope);
  } catch (cause) {
    fail(`with.token could not be resolved (${(cause as Error).message})`);
  }
  if (token === '') fail('with.token resolved to an empty string');
  const jwksUri = context.with.jwks_uri;
  if (typeof jwksUri !== 'string' || jwksUri === '') fail('with.jwks_uri must be a nonempty relative path');
  const expectedTyp = normalizeTyp(
    typeof context.with.expected_typ === 'string' ? context.with.expected_typ : DEFAULT_TYP,
    'with.expected_typ',
  );
  const allowed = Array.isArray(context.with.algs) ? context.with.algs.map(String) : DEFAULT_ALGS;
  const requireKid = context.with.require_kid === true;

  // RFC 7515 section 4: compact serialization is exactly three base64url
  // segments joined by dots. Never `trim()`: whitespace before/after a
  // segment (or a base64 `=` tail) would be silently accepted by a permissive
  // decoder, changing the bytes the SUT actually returned. This matters most
  // for RFC 9964 Table 1: a 4412-char ML-DSA-65 signature must be exactly
  // 4412 characters on the ORIGINAL token, not after normalization.
  if (token !== token.trim() || /[^A-Za-z0-9._-]/.test(token)) {
    fail('token is not canonical compact serialization (whitespace, padding or non-base64url characters are not accepted)');
  }
  const parts = token.split('.');
  if (parts.length !== 3) fail(`token is not a compact JWS (expected 3 segments, got ${parts.length})`);
  for (const [index, name] of [[0, 'header'], [1, 'payload']] as const) {
    if (decodeBase64urlStrict(parts[index]!) === undefined) fail(`${name} segment is not canonical base64url`);
  }
  // An empty signature is legal compact serialization for `alg: none`, which
  // is rejected explicitly below; any nonempty segment must be canonical.
  if (parts[2] !== '' && decodeBase64urlStrict(parts[2]!) === undefined) fail('signature segment is not canonical base64url');
  const header = parseSegment(parts[0]!, 'header');
  parseSegment(parts[1]!, 'payload');

  const alg = header.alg;
  if (typeof alg !== 'string' || alg === '') fail('header has no alg');
  if (alg.toLowerCase() === 'none') fail('alg "none" is not acceptable: the token is unsigned');
  if (/^HS/i.test(alg)) fail(`alg "${alg}" is symmetric and cannot be verified from a public JWKS (the shared key is not available to the runner)`);
  const spec = ALGS[alg];
  if (spec === undefined) fail(`alg "${alg}" is not supported by the runner`);
  if (!allowed.includes(alg)) fail(`alg "${alg}" is not in the allowed algs [${allowed.join(', ')}]`);
  if (normalizeTyp(header.typ, 'header typ') !== expectedTyp) fail(`header typ ${JSON.stringify(header.typ)} does not match expected typ "${expectedTyp}"`);

  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  if (requireKid && kid === undefined) fail('header has no kid but with.require_kid is set');

  const keys = await fetchJwks(context, jwksUri);
  let candidates: Record<string, unknown>[];
  if (kid !== undefined) {
    const byKid = keys.filter((k) => k.kid === kid);
    if (byKid.length === 0) fail(`no JWK with kid "${kid}" in the JWKS (${keys.length} key(s) published)`);
    candidates = byKid.filter((k) => compatible(k, alg, spec));
    if (candidates.length === 0) fail(`JWK with kid "${kid}" is not compatible with alg "${alg}"`);
  } else {
    candidates = keys.filter((k) => compatible(k, alg, spec));
    if (keys.length === 0) fail('no JWK in the JWKS');
    if (candidates.length === 0) fail(`no JWK in the JWKS is compatible with alg "${alg}"`);
    if (candidates.length > 1) fail(`token has no kid and ${candidates.length} JWKs are compatible with alg "${alg}"; cannot select a key`);
  }

  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`);
  // RFC 7515 section 5.2 step 7: the signature segment must be canonical
  // base64url; a permissive decode would silently truncate an invalid tail.
  const signature = decodeBase64urlStrict(parts[2]);
  if (signature === undefined) fail('signature segment is not canonical base64url');
  if (spec.ec !== undefined && signature.length !== spec.ec.size) fail('signature verification failed (bad ECDSA signature length)');
  // RFC 9964 §7.3: an ML-DSA signature is exactly the Table 1 length; a
  // truncated (or otherwise mis-sized) signature is rejected before verify.
  if (spec.akp !== undefined && signature.length !== spec.akp.sigBytes) {
    fail(`signature verification failed (bad ML-DSA signature length: got ${signature.length} bytes, expected ${spec.akp.sigBytes})`);
  }
  // The encoded token budget is observable on the original segment: canonical
  // base64url of the Table 1 byte length has a fixed character count (3309 ->
  // 4412, 2420 -> 3227, 4627 -> 6170). Strict decoding above already implies
  // this, but assert it explicitly so a noncanonical representation cannot be
  // mistaken for a Table 1-sized signature. No whole-token ceiling is imposed.
  const expectedChars = Math.ceil((spec.akp?.sigBytes ?? 0) * 4 / 3);
  if (spec.akp !== undefined && parts[2]!.length !== expectedChars) {
    fail(`signature verification failed (bad ML-DSA encoded signature length: got ${parts[2]!.length} characters, expected ${expectedChars})`);
  }
  for (const jwk of candidates) {
    let key: KeyObject;
    try {
      key = createPublicKey({ key: jwk as unknown as JsonWebKeyInput['key'], format: 'jwk' });
    } catch {
      continue;
    }
    const keyInput = spec.ec !== undefined
      ? { key, dsaEncoding: 'ieee-p1363' as const }
      : spec.padding === 'pss'
        ? { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: Number(spec.hash!.slice(3)) / 8 /* RFC 7518 3.5: salt length = digest length */ }
        : { key };
    if (verify(spec.hash, signingInput, keyInput, signature)) {
      return {
        status: 200,
        headers: {},
        body: { verified: true, alg, ...(kid !== undefined ? { kid } : {}), typ: header.typ },
      };
    }
  }
  return fail('signature verification failed');
}
