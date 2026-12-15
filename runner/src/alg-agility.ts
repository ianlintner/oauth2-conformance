/**
 * `check-alg-jwks` helper: cross-check a captured metadata signing-alg list
 * against the issuer's published JWKS (ALG-JWKS-key-per-advertised-alg and
 * ALG-JWKS-alg-matches-kty).
 *
 * Fails closed: missing metadata, an empty JWKS, an advertised asymmetric alg
 * without a compatible keyed JWK, or a JWK whose `alg` disagrees with its
 * `kty`/`crv` all throw. A scenario using this step can never pass vacuously.
 *
 * with: metadata (object or JSON string, supports {{var}}), jwks (object or
 * JSON string, supports {{var}}), algs (optional list of metadata member
 * names to check; defaults to id_token_signing_alg_values_supported and
 * introspection_signing_alg_values_supported). By default the introspection
 * member is OPTIONAL (RFC 9701 7): when absent from metadata it is skipped,
 * but if present it must be a nonempty string array. Use with.algs when a
 * member is mandatory for the scenario.
 */
import { interpolate } from './scenario.js';
import { decodeBase64urlStrict } from './jwt.js';
import type { HelperContext } from './runner.js';
import type { ActualResponse } from './compare.js';

/** D-ALG-3 asymmetric algorithm set (the symmetric HS* and `none` are excluded). */
export const ML_DSA_ALGS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;

export const ASYMMETRIC_ALGS = [
  'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA',
  ...ML_DSA_ALGS,
] as const;

/** RFC 9964 Table 1: exact encoded public-key size, in bytes, per ML-DSA level. */
export const AKP_PUB_BYTES = {
  'ML-DSA-44': 1312,
  'ML-DSA-65': 1952,
  'ML-DSA-87': 2592,
} as const;

type AlgName = typeof ASYMMETRIC_ALGS[number];
type KeySpec = { kty: string; crv?: string; akpPubBytes?: number };

const ALG_KEYS: Record<AlgName, KeySpec> = {
  RS256: { kty: 'RSA' }, RS384: { kty: 'RSA' }, RS512: { kty: 'RSA' },
  PS256: { kty: 'RSA' }, PS384: { kty: 'RSA' }, PS512: { kty: 'RSA' },
  ES256: { kty: 'EC', crv: 'P-256' }, ES384: { kty: 'EC', crv: 'P-384' }, ES512: { kty: 'EC', crv: 'P-521' },
  // RFC 8037: EdDSA may use either Ed25519 or Ed448; ED_CURVES decides below.
  EdDSA: { kty: 'OKP' },
  // RFC 9964: AKP keys must carry an `alg` and a `pub` of exactly the Table 1
  // size; `priv` (the secret seed) must never be present in a public key.
  'ML-DSA-44': { kty: 'AKP', akpPubBytes: AKP_PUB_BYTES['ML-DSA-44'] },
  'ML-DSA-65': { kty: 'AKP', akpPubBytes: AKP_PUB_BYTES['ML-DSA-65'] },
  'ML-DSA-87': { kty: 'AKP', akpPubBytes: AKP_PUB_BYTES['ML-DSA-87'] },
};

const DEFAULT_MEMBERS = ['id_token_signing_alg_values_supported', 'introspection_signing_alg_values_supported'];
const ED_CURVES = ['Ed25519', 'Ed448'];

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** True when the key material (`kty`/`crv`/`alg`) can sign with `alg`. */
function keyMaterialCompatibleWithAlg(jwk: Record<string, unknown>, alg: AlgName): boolean {
  const spec = ALG_KEYS[alg];
  if (jwk.kty !== spec.kty) return false;
  if (spec.akpPubBytes !== undefined) {
    // RFC 9964: an AKP key's `alg` is REQUIRED and MUST equal the alg being
    // checked (a missing `alg` is not allowed here, unlike the RFC 7517
    // OPTIONAL default). `pub` is REQUIRED with a fixed Table 1 length in
    // canonical base64url, and `priv` (the secret seed) MUST NOT be present in
    // a public key.
    if (jwk.alg !== alg) return false;
    if (jwk.priv !== undefined || jwk.d !== undefined) return false;
    if (typeof jwk.pub !== 'string') return false;
    // Strict, canonical base64url only: a permissive decode would let an
    // invalid `pub` (e.g. one with a trailing `!`) masquerade as the right
    // length. RFC 7515 section 2 / RFC 9964 section 3.
    if ((decodeBase64urlStrict(jwk.pub)?.length ?? -1) !== spec.akpPubBytes) return false;
  }
  if (typeof jwk.alg === 'string' && jwk.alg !== alg) return false;
  if (spec.crv !== undefined && jwk.crv !== spec.crv) return false;
  if (spec.kty === 'OKP' && (typeof jwk.crv !== 'string' || !ED_CURVES.includes(jwk.crv))) return false;
  return true;
}

/** True when a JWK can sign with `alg` and is published with a usable kid. */
export function keyCompatibleWithAlg(jwk: unknown, alg: AlgName): boolean {
  if (!isObject(jwk)) return false;
  if (typeof jwk.kid !== 'string' || jwk.kid === '') return false;
  // RFC 9964 section 3: an AKP key MUST be published with `use: sig` (it is a
  // signing key). This is a local publication requirement for AKP only and
  // does not change the OPTIONAL `use` for classical RSA/EC/OKP keys.
  if (specAkp(jwk) && jwk.use !== 'sig') return false;
  if (jwk.use !== undefined && jwk.use !== 'sig') return false;
  return keyMaterialCompatibleWithAlg(jwk, alg);
}

/** True when `jwk` is an AKP key (RFC 9964 key type). */
function specAkp(jwk: Record<string, unknown>): boolean {
  return jwk.kty === 'AKP';
}

/**
 * Reason an AKP key fails its RFC 9964 §3 publication requirements, or undefined
 * when it is a well-formed published AKP key. RFC 9964 makes `alg` and `pub`
 * REQUIRED and `priv` MUST NOT appear; the profile additionally requires every
 * PUBLISHED AKP key to be keyed (`kid`) and a signing key (`use: sig`, since an
 * AKP key is a signing key). This is checked per AKP entry in the JWKS — not only
 * during advertised-alg candidate selection — so a mixed JWKS cannot smuggle a
 * non-conforming AKP key past the check on the strength of one good key.
 */
function akpPublicationProblem(jwk: Record<string, unknown>): string | undefined {
  if (!specAkp(jwk)) return undefined;
  const problems: string[] = [];
  if (typeof jwk.alg !== 'string' || !(ML_DSA_ALGS as readonly string[]).includes(jwk.alg)) problems.push('missing/unknown alg');
  if (jwk.use !== 'sig') problems.push(jwk.use === undefined ? 'missing use:sig' : `use:${String(jwk.use)}`);
  if (typeof jwk.kid !== 'string' || jwk.kid === '') problems.push('missing kid');
  if (jwk.priv !== undefined || jwk.d !== undefined) problems.push('carries priv/d');
  if (typeof jwk.pub !== 'string') {
    problems.push('missing pub');
  } else if ((decodeBase64urlStrict(jwk.pub)?.length ?? -1) !== AKP_PUB_BYTES[jwk.alg as keyof typeof AKP_PUB_BYTES]) {
    problems.push('wrong pub length');
  }
  return problems.length === 0 ? undefined : `AKP key ${problems.join(', ')}`;
}

/**
 * Consistency of a key material's own `alg` with `kty`/`crv` (RFC 7517 4.4,
 * RFC 7518 3.1 table, RFC 8037). Only JWS signing algs are in scope: an
 * encryption key (e.g. `alg: RSA-OAEP`, `use: enc`) or a symmetric key is not
 * a signing-alg claim and is left alone. `use`/`kid` are OPTIONAL and are not
 * required here; the advertised-alg loop below checks keyed JWKs separately.
 * A missing `alg` is allowed (RFC 7517 marks it OPTIONAL); a present JWS
 * signing `alg` must be a D-ALG-3 value compatible with the key material.
 */
export function jwkAlgConsistent(jwk: unknown): boolean {
  if (!isObject(jwk)) return false;
  if (typeof jwk.kty !== 'string' || jwk.kty === '') return false;
  // RFC 9964: an AKP (ML-DSA) key must carry an `alg` (REQUIRED) and a `pub`
  // of the Table 1 length; missing `alg`/`pub`, a wrong `pub` size, or a
  // `priv`/`d` present all fail. This must run BEFORE the `alg === undefined`
  // early return below, which would otherwise let an alg-less AKP key through.
  if (jwk.kty === 'AKP') {
    return typeof jwk.alg === 'string'
      && (ML_DSA_ALGS as readonly string[]).includes(jwk.alg)
      && keyMaterialCompatibleWithAlg(jwk, jwk.alg as AlgName);
  }
  if (jwk.alg === undefined) return true;
  if (typeof jwk.alg !== 'string') return false;
  if (!ASYMMETRIC_ALGS.includes(jwk.alg as AlgName)) return true;
  return keyMaterialCompatibleWithAlg(jwk, jwk.alg as AlgName);
}

/**
 * Return every reason the metadata/JWKS pair fails the profile checks.
 * Empty output means the pair passes. Missing metadata, an empty JWKS, an
 * empty set of advertised asymmetric algs, a required member that is not a
 * nonempty array of strings, or a member passed as optional that is present
 * but empty are all failures (no vacuous pass). Optional members (by default
 * the RFC 9701 7 introspection member) that are absent are skipped; pass an
 * explicit empty fourth argument when every member must be present.
 */
export function algJwksProblems(
  metadata: unknown,
  jwks: unknown,
  members: string[] = DEFAULT_MEMBERS,
  optionalMembers: string[] = DEFAULT_MEMBERS.slice(1),
): string[] {
  const problems: string[] = [];
  if (!isObject(metadata)) return ['metadata is missing or not a JSON object'];
  if (!isObject(jwks) || !Array.isArray(jwks.keys)) return ['JWKS is missing or has no keys array'];
  if (members.length === 0) return ['no metadata alg members were requested'];
  const keys = jwks.keys;
  if (keys.length === 0) return ['JWKS has no keys'];

  for (const [index, jwk] of keys.entries()) {
    if (!jwkAlgConsistent(jwk)) problems.push(`JWKS key ${index} has an alg inconsistent with its kty/crv`);
    // Every PUBLISHED AKP key must satisfy its RFC 9964 §3 publication shape
    // (keyed, use:sig, alg + pub, no priv/d), independently of which algs the
    // metadata advertises: a mixed JWKS cannot smuggle a malformed AKP key past
    // the check on the strength of one conforming key.
    const akpProblem = akpPublicationProblem(jwk);
    if (akpProblem !== undefined) problems.push(`JWKS key ${index} is an ${akpProblem}`);
  }

  const advertised = new Set<string>();
  let presentMembers = 0;
  for (const member of members) {
    const value = metadata[member];
    if (value === undefined && optionalMembers.includes(member)) continue;
    if (!Array.isArray(value) || value.length === 0 || !value.every((v) => typeof v === 'string' && v !== '')) {
      problems.push(`metadata member ${member} is missing or not a nonempty string array`);
      continue;
    }
    presentMembers += 1;
    for (const alg of value as string[]) {
      if (ASYMMETRIC_ALGS.includes(alg as AlgName)) advertised.add(alg);
    }
  }
  if (presentMembers === 0) problems.push('no advertised signing alg members were present');
  if (advertised.size === 0) problems.push('no asymmetric signing algs were advertised');
  for (const alg of [...advertised].sort()) {
    if (!keys.some((key) => keyCompatibleWithAlg(key, alg as AlgName))) {
      problems.push(`no keyed JWK in the JWKS can sign with advertised alg ${alg}`);
    }
  }
  return problems;
}

function resolveValue(context: HelperContext, name: string): unknown {
  const value = context.with[name];
  const text = typeof value === 'string' ? interpolate(value, context.scope) : value;
  if (isObject(text)) return text;
  if (typeof text === 'string' && text !== '') {
    try {
      const parsed: unknown = JSON.parse(text);
      if (isObject(parsed)) return parsed;
    } catch {
      // Fall through to the descriptive error.
    }
  }
  throw new Error(`check-alg-jwks: with.${name} must be a metadata/JWKS object (or a JSON string resolving to one)`);
}

/**
 * The single capture variable a `with.*` value references, when it is EXACTLY
 * one `{{name}}` reference with no surrounding literal text. Returns undefined
 * for any literal object, a non-string, or a string with extra content. This is
 * what binds a pq-default document to a scope capture: a partial or embedded
 * `{{` cannot name the capture unambiguously.
 */
function referencedCapture(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const match = /^\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}$/.exec(value.trim());
  return match?.[1];
}

/**
 * Strip trailing '/' characters from an already-validated absolute URL string
 * for exact issuer-vs-base-URL comparison. A linear scan, not a regex, so an
 * attacker-controlled `issuer` string cannot drive a polynomial-traversal
 * regular expression (CodeQL: the `/\/+$/` nested-quantifier form is flagged).
 */
function trimTrailingSlash(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end -= 1;
  return value.slice(0, end);
}

export async function checkAlgJwks(context: HelperContext): Promise<ActualResponse> {
  if (context.sut?.algAgility === undefined) {
    throw new Error('check-alg-jwks: alg-agility is not configured (set sutConfig.algAgility)');
  }
  const metadata = resolveValue(context, 'metadata');
  const jwks = resolveValue(context, 'jwks');
  // Contract section 7.16: with.require_pq_default (non-boolean values are
  // rejected too — an unsupported option must fail closed, never be ignored).
  if (context.with.require_pq_default !== undefined) {
    if (context.with.require_pq_default !== true) {
      throw new Error('check-alg-jwks: with.require_pq_default must be boolean true');
    }
    if (context.sut?.pqDefault === undefined) {
      throw new Error('check-alg-jwks: pq-default is not configured (set sutConfig.pqDefault)');
    }
    // Provenance: pq-default must be proven against the SUT under test in THIS
    // run, never against a literal document or another issuer's capture.
    // (a) Both `with.metadata` and `with.jwks` must be exact `{{var}}` references
    //     to scope variables captured from an actual HTTP response this run
    //     (tracked in HelperContext.httpCaptures by the runner when a `request`
    //     step's capture succeeds). A literal object (or a literal JSON string,
    //     even one containing `{{`) can be written without a single HTTP request,
    //     and a helper-output or harness-supplied value was not served by the
    //     SUT, so none of those can prove the SUT served the document.
    for (const name of ['metadata', 'jwks'] as const) {
      const ref = referencedCapture(context.with[name]);
      if (ref === undefined) {
        throw new Error(`check-alg-jwks: pq-default requires with.${name} to be a single {{var}} reference to a captured value (a literal or embedded-marker document cannot prove the SUT served it)`);
      }
      if (context.httpCaptures === undefined || !context.httpCaptures.has(ref)) {
        throw new Error(`check-alg-jwks: pq-default requires with.${name} to reference a value captured from an HTTP response this run ({{${ref}}} was not captured from the SUT)`);
      }
    }
    // (b) The harness must know the SUT base URL and the metadata issuer must
    //     equal it EXACTLY (a same-origin issuer with a different path is a
    //     different SUT directory and must not satisfy the claim).
    if (context.baseUrl === undefined) {
      throw new Error('check-alg-jwks: pq-default requires a SUT base URL (HelperContext.baseUrl is not configured)');
    }
    const issuer = (metadata as Record<string, unknown>).issuer;
    if (typeof issuer !== 'string' || issuer === '') {
      throw new Error('check-alg-jwks: pq-default metadata must carry an issuer (captured document has no issuer)');
    }
    let baseOrigin: string;
    let issuerOrigin: string;
    try {
      baseOrigin = new URL(context.baseUrl).origin;
      issuerOrigin = new URL(issuer).origin;
    } catch {
      throw new Error('check-alg-jwks: pq-default metadata issuer (or the SUT base URL) is not an absolute URL');
    }
    if (baseOrigin !== issuerOrigin || trimTrailingSlash(context.baseUrl) !== trimTrailingSlash(issuer)) {
      throw new Error('check-alg-jwks: pq-default metadata issuer does not exactly match the SUT base URL (captured document is from a different SUT)');
    }
    // Require the pq-default assertions: ML-DSA-65 is advertised and an AKP
    // ML-DSA-65 key is published before the generic checks run, so a server
    // whose server-created default provisions a post-quantum key proves it.
    const advertise = (member: string): boolean => {
      const value = (metadata as Record<string, unknown>)[member];
      return Array.isArray(value) && value.includes('ML-DSA-65');
    };
    const idTokenAdvertised = advertise('id_token_signing_alg_values_supported');
    const introspection = (metadata as Record<string, unknown>).introspection_signing_alg_values_supported;
    const introspectionAdvertised = introspection !== undefined ? advertise('introspection_signing_alg_values_supported') : true;
    if (!idTokenAdvertised || !introspectionAdvertised) {
      throw new Error('check-alg-jwks: pq-default requires ML-DSA-65 to be advertised in id_token_signing_alg_values_supported (and introspection_signing_alg_values_supported when present)');
    }
    const keys = (jwks as { keys?: unknown }).keys;
    const akpMlDsa65 = Array.isArray(keys) && keys.some((key) => keyCompatibleWithAlg(key, 'ML-DSA-65'));
    if (!akpMlDsa65) {
      throw new Error('check-alg-jwks: pq-default requires an AKP ML-DSA-65 key in the JWKS');
    }
  }
  const rawMembers = context.with.algs;
  if (rawMembers !== undefined && (!Array.isArray(rawMembers) || rawMembers.length === 0 || !rawMembers.every((v) => typeof v === 'string' && v !== ''))) {
    throw new Error('check-alg-jwks: with.algs must be a nonempty string array of metadata member names');
  }
  const explicit = rawMembers !== undefined;
  const members = explicit ? rawMembers as string[] : DEFAULT_MEMBERS;
  // RFC 9701 7 marks introspection_signing_alg_values_supported OPTIONAL;
  // an OP without JWT introspection is not a failure by default. Explicit
  // with.algs requests are all mandatory.
  const problems = explicit
    ? algJwksProblems(metadata, jwks, members, [])
    : algJwksProblems(metadata, jwks, members);
  if (problems.length > 0) throw new Error(`check-alg-jwks: ${problems.join('; ')}`);
  return {
    status: 200,
    headers: {},
    body: { checked: true, members, keys: (jwks as { keys: unknown[] }).keys.length },
  };
}
