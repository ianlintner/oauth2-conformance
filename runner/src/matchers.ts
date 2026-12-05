/**
 * Declarative matchers used inside `expect.json` values.
 *
 * `expect.json` is otherwise an exact shape: undeclared fields are ignored and
 * declared fields must deep-equal after normalization. A small set of $prefixed
 * matcher object nodes relax that where an RFC needs a non-exact assertion:
 *
 *   - `{ "$contains": value }`    the actual array must contain `value`;
 *   - `{ "$nonempty": true }`     the actual array must contain at least one entry;
 *   - `{ "$absent": true }`       this member must NOT be present in the actual
 *                                 object (asserts absence, opposite of the default
 *                                 "must be present").
 *   - `{ "$includes": value }`    the actual string or array must include `value`
 *                                 as a substring / member; on a string this is a
 *                                 substring check; on an array this is the same
 *                                 as `$contains`.
 *   - `{ "$gt": value }`          the actual numeric value must be strictly
 *                                 greater than `value`.
 *   - `{ "$lt": value }`          the actual numeric value must be strictly
 *                                 less than `value`.
 *   - `{ "$ltCapture": [a, b] }`  the numeric capture `a` must be strictly less
 *                                 than numeric capture `b` (cross-claim order).
 *   - `{ "$gtCapture": [a, b] }`  the numeric capture `a` must be strictly
 *                                 greater than numeric capture `b`.
 *
 *   - `{ "$schemeOfCapture": name }` the actual string is an absolute URL whose
 *                                 scheme equals the scheme of the URL held in
 *                                 capture `name` (case-insensitive).
 *   - `{ "$rsaModulusBitsAtLeast": { bits, any? } }` on a JWKS body: every RSA
 *                                 `n` decodes to at least `bits` bits, ignoring
 *                                 EC/OKP keys; `any: true` requires at least one
 *                                 RSA key that large. Malformed moduli fail.
 *
 * Only these forms are recognized. Any other object is treated as a
 * literal object, so a real JSON member named `$contains` is unreachable in
 * expectation data — acceptable, because OAuth2 responses never carry such
 * keys.
 */

/** Sole key of a matcher object, or undefined when the object is not a matcher. */
export function matcherKey(value: unknown): string | undefined {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const keys = Object.keys(value as Record<string, unknown>);
  if (keys.length !== 1) return undefined;
  const key = keys[0]!;
  return key.startsWith('$') ? key : undefined;
}

/** True when `value` is exactly `{ "$present": true }`. */
export function isPresentMatcher(value: unknown): boolean {
  return matcherKey(value) === '$present' && (value as Record<string, unknown>).$present === true;
}

/** True when `value` is exactly `{ "$absent": true }`. */
export function isAbsentMatcher(value: unknown): boolean {
  return matcherKey(value) === '$absent' && (value as Record<string, unknown>).$absent === true;
}

/** True when `value` is exactly `{ "$nonempty": true }`. */
export function isNonemptyMatcher(value: unknown): boolean {
  return matcherKey(value) === '$nonempty' && (value as Record<string, unknown>).$nonempty === true;
}

/** True when `value` is a `{ "$contains": X }` matcher, for any X. */
export function isContainsMatcher(value: unknown): boolean {
  return matcherKey(value) === '$contains';
}

/** True when `value` is a `{ "$includes": X }` matcher, for any X. */
export function isIncludesMatcher(value: unknown): boolean {
  return matcherKey(value) === '$includes';
}

/** True when `value` is a `{ "$gt": X }` matcher, for any numeric X. */
export function isGtMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$gt') return false;
  return typeof (value as Record<string, unknown>).$gt === 'number';
}

/** True when `value` is a `{ "$lt": X }` matcher, for any numeric X. */
export function isLtMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$lt') return false;
  return typeof (value as Record<string, unknown>).$lt === 'number';
}

/** True when `value` is a `{ "$ltCapture": [a, b] }` matcher of two capture names. */
export function isLtCaptureMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$ltCapture') return false;
  const refs = (value as Record<string, unknown>).$ltCapture;
  return Array.isArray(refs) && refs.length === 2 && refs.every((ref) => typeof ref === 'string' && ref.length > 0);
}

/** True when `value` is a `{ "$gtCapture": [a, b] }` matcher of two capture names. */
export function isGtCaptureMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$gtCapture') return false;
  const refs = (value as Record<string, unknown>).$gtCapture;
  return Array.isArray(refs) && refs.length === 2 && refs.every((ref) => typeof ref === 'string' && ref.length > 0);
}

/** True when `value` is a `{ "$regex": "<pattern>" }` matcher with a string pattern. */
export function isRegexMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$regex') return false;
  return typeof (value as Record<string, unknown>).$regex === 'string';
}

/** True when `value` is a `{ "$hasKeyType": kty | [kty, ...] }` matcher. */
export function isHasKeyTypeMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$hasKeyType') return false;
  const kty = (value as Record<string, unknown>).$hasKeyType;
  const values = Array.isArray(kty) ? kty : [kty];
  return values.length > 0 && values.every((entry) => typeof entry === 'string' && ['RSA', 'EC', 'OKP'].includes(entry));
}

/** True when `value` is a `{ "$rsaModulusBitsAtLeast": { bits, any? } }` matcher. */
export function isRsaModulusMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$rsaModulusBitsAtLeast') return false;
  const opts = (value as Record<string, unknown>).$rsaModulusBitsAtLeast;
  return opts !== null && typeof opts === 'object' && !Array.isArray(opts)
    && Number.isInteger((opts as Record<string, unknown>).bits)
    && ((opts as Record<string, unknown>).any === undefined || typeof (opts as Record<string, unknown>).any === 'boolean');
}

/** Decode a base64url JWK modulus and return its bit length, or undefined when malformed. */
export function rsaModulusBits(n: unknown): number | undefined {
  if (typeof n !== 'string' || !/^[A-Za-z0-9_-]+$/.test(n)) return undefined;
  const bytes = Buffer.from(n, 'base64url');
  if (bytes.length < 128) return undefined;
  const first = bytes[0]!;
  if (first === 0) return undefined; // a JWK modulus is unsigned, minimally encoded
  if (bytes.length > 1 && first < 0x80) return undefined;
  // clz32 counts the 24 high zero bits of a byte-sized value too.
  return bytes.length * 8 - Math.clz32(first) + 24;
}

/** True when `value` is a `{ "$schemeOfCapture": "<capture>" }` matcher with a non-empty capture name. */
export function isSchemeOfCaptureMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$schemeOfCapture') return false;
  const ref = (value as Record<string, unknown>).$schemeOfCapture;
  return typeof ref === 'string' && ref.length > 0;
}

/** URI scheme (lowercased) of an absolute URL string, or undefined when it has none. */
export function uriScheme(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const match = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(value);
  return match === null ? undefined : match[1]!.toLowerCase();
}
