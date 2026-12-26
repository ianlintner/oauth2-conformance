/**
 * Response comparison: decide whether an actual HTTP response satisfies a
 * scenario expectation.
 *
 * Extracted from typescript-oauth2-server `src/conformance/runner.ts`
 * (@d1999bf) and split out so the black-box false-PASS self-tests can exercise
 * it directly. Semantics preserved:
 *  - a declared `expect.status` must match exactly;
 *  - declared `expect.headers` must be present, case-insensitively, with
 *    exact (post-interpolation) values;
 *  - declared `expect.json` keys must be present and deep-equal after
 *    normalization;
 *  - `expect.jsonSchema` is an additional constraint on the normalized body;
 *  - `expect.redirect` asserts the Location and its query/fragment pairs.
 *
 * Every difference is reported as a structured diff, so a failure explains
 * itself instead of raising an opaque assertion error.
 */

import { NORMALIZED, normalizePayload } from './normalize.js';
import type { ScenarioExpectation } from './scenario.js';
import { interpolate } from './scenario.js';
import { isAbsentMatcher, isPresentMatcher, isContainsMatcher, isNonemptyMatcher, isNonemptyStringMatcher, isNotContainsMatcher, isGtMatcher, isLtMatcher, isLtCaptureMatcher, isGtCaptureMatcher, isNotEqualCaptureMatcher, isIncludesMatcher, isRegexMatcher, isSchemeOfCaptureMatcher, isHasKeyTypeMatcher, isRsaModulusMatcher, rsaModulusBits, uriScheme, isHeaderCheck, isAnyHeaderCheckSpec, headerCheckFailure, compileScenarioRegex, escapeRegExp, ownField, type HeaderCheck } from './matchers.js';
import { decodeJwtSegments, fieldAt } from './jwt.js';

/** Upper bound on a `$regex` pattern length, after `{{var}}` substitution. */
const MAX_REGEX_LENGTH = 512;

/**
 * `actual` value recorded for a failed `$absent` matcher. `$absent` asserts a
 * secret/credential/private-key member is NOT published, so when it is present
 * the present value is the very material the check exists to keep private and
 * must never be echoed into a diff. A diff with `expected: '$absent'` whose
 * `actual` is anything else was produced by an older runner that predates the
 * redaction; ingestion (refresh-ports) rejects such a diff rather than commit
 * the secret, and this constant is the single source of the marker string.
 */
export const ABSENT_REDACTED = '<redacted: forbidden member present>';

/** A `{{name}}` reference (same grammar as `scenario.ts` `VAR_PATTERN`). */
const VAR_REF = /\{\{([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)\}\}/g;

/** Minimal view of the run's captured-value scope (`Map<string, string>`). */
export interface CaptureScope {
  get(name: string): string | undefined;
}

export interface ActualResponse {
  status: number;
  headers: Record<string, string>;
  /** Parsed JSON body, or `undefined` when the body was not JSON. */
  body: unknown;
  /** Raw response body text, for bodies that are not JSON. */
  text?: string;
  /** Effective redirect target parsed from the Location header, when present. */
  redirect?: { location: string; query: Record<string, string>; fragment: Record<string, string> };
}

export interface Diff {
  path: string;
  expected: unknown;
  actual: unknown;
  reason: string;
}

// Both response values and resolved expectations can contain credentials. Keep
// paths (from scenario keys) and fixed reasons, never the compared values. Only
// purpose-built summaries (HTTP status, JWK types/sizes, $absent) opt out.
function mismatch(path: string, reason: string, expected = '<redacted>'): Diff {
  return { path, reason, expected, actual: '<redacted>' };
}

export function headerValue(headers: Record<string, string>, name: string): string | undefined {
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === target) return value;
  }
  return undefined;
}

function isNormalized(value: unknown): boolean {
  return value === NORMALIZED;
}

/**
 * Interpolate a `$regex` pattern's `{{name}}` references, escaping each
 * substituted value so SUT-captured text matches *literally* rather than
 * becoming regex syntax (which a malicious or accidental capture could turn
 * into a ReDoS pattern). Authored literal pattern text is left untouched, so
 * trusted scenario regexes keep their meaning; trusted config substitutions
 * such as `{{metrics.requestsTotal}}` (plain identifiers) resolve unchanged.
 */
function interpolateRegex(pattern: string, scope: CaptureScope | undefined): string {
  if (scope === undefined) return pattern;
  return pattern.replace(VAR_REF, (_match, name: string) => {
    const found = scope.get(name);
    if (found === undefined) throw new Error(`unbound variable ${name}`);
    return escapeRegExp(found);
  });
}

/**
 * Recursively resolve `{{name}}` references in `expect.json`/`expect.headers`
 * string leaves against the run's capture scope, leaving matcher nodes and
 * non-string values untouched. A `$regex` matcher's pattern is NOT
 * interpolated here: it is handled by `interpolateRegex` at comparison time so
 * captured text is escaped instead of becoming regex syntax. A string that
 * contains no `{{...}}` reference is returned unchanged.
 */
function interpolateLeaves(value: unknown, scope?: CaptureScope): unknown {
  if (scope === undefined) return value;
  if (isRegexMatcher(value)) return value;
  if (isNotEqualCaptureMatcher(value)) return value;
  if (typeof value === 'string') return value.includes('{{') ? interpolate(value, scope) : value;
  if (Array.isArray(value)) return value.map((entry) => interpolateLeaves(entry, scope));
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([key, entry]) => [key, interpolateLeaves(entry, scope)]));
  }
  return value;
}

/** Only these fixed labels may cross the report boundary, never arbitrary kty text. */
export function observedKeyTypes(keys: unknown[]): string[] {
  const observed = new Set<string>();
  for (const key of keys) {
    const kty = key !== null && typeof key === 'object' ? (key as { kty?: unknown }).kty : undefined;
    if (typeof kty === 'string' && ['RSA', 'EC', 'OKP', 'oct', 'AKP'].includes(kty)) observed.add(kty);
  }
  return [...observed];
}

/** Structural comparison where an expected `NORMALIZED` matches anything present. */
function deepDiff(expected: unknown, actual: unknown, path: string, diffs: Diff[], scope?: CaptureScope, rawActual?: unknown): void {
  if (isNormalized(expected)) {
    if (actual === undefined) {
      diffs.push(mismatch(path, 'missing required field'));
    }
    return;
  }
  if (isHasKeyTypeMatcher(expected)) {
    const requested = (expected as { $hasKeyType: string | string[] }).$hasKeyType;
    const accepted = Array.isArray(requested) ? requested : [requested];
    const keys = Array.isArray(actual) ? actual : (actual && typeof actual === 'object' ? (actual as { keys?: unknown }).keys : undefined);
    // Even kty is untrusted: publish a bounded set of recognized names only.
    const observed = observedKeyTypes(Array.isArray(keys) ? keys : []);
    if (!accepted.some((type) => observed.includes(type))) {
      const types = accepted.join(' or ');
      diffs.push({
        path, expected: `<JWK with kty ${types}>`, actual: observed,
        reason: !Array.isArray(keys) || keys.length === 0 ? 'missing JWK set' : `no JWK with kty ${types}`,
      });
    }
    return;
  }
  if (isRsaModulusMatcher(expected)) {
    const { bits, any } = (expected as { $rsaModulusBitsAtLeast: { bits: number; any?: boolean } }).$rsaModulusBitsAtLeast;
    const keys = Array.isArray(actual) ? actual : (actual && typeof actual === 'object' ? (actual as { keys?: unknown }).keys : undefined);
    if (!Array.isArray(keys) || keys.length === 0) {
      diffs.push({ path, expected: `<RSA keys >= ${bits} bits>`, actual: [], reason: 'missing JWK set' });
      return;
    }
    const rsa = keys.filter((key) => key !== null && typeof key === 'object' && (key as { kty?: unknown }).kty === 'RSA');
    const sizes = rsa.map((key) => rsaModulusBits((key as { n?: unknown }).n));
    const invalid = sizes.some((size) => size === undefined);
    const meets = sizes.filter((size): size is number => size !== undefined).map((size) => size >= bits);
    const ok = !invalid && (any === true ? meets.some(Boolean) : meets.every(Boolean));
    if (!ok) {
      diffs.push({
        path,
        expected: any === true ? `<any RSA key >= ${bits} bits>` : `<all RSA keys >= ${bits} bits>`,
        actual: rsa.length === 0 ? '<no RSA keys>' : sizes.map((size) => size === undefined ? '<invalid RSA modulus>' : `${size} bits`).join(', '),
        reason: invalid ? 'invalid RSA modulus' : 'RSA modulus below required size',
      });
    }
    return;
  }
  // Declarative matchers relax the otherwise-exact shape for RFC needs that a
  // strict deep-equal cannot express. Matcher nodes appear only in `expect.json`.
  if (isContainsMatcher(expected)) {
    const needle = (expected as { $contains: unknown }).$contains;
    if (!Array.isArray(actual) || !actual.includes(needle)) {
      diffs.push(mismatch(path, 'array does not contain the expected value', '$contains'));
    }
    return;
  }
  if (isNotContainsMatcher(expected)) {
    const forbidden = (expected as { $notContains: string[] }).$notContains;
    if (Array.isArray(actual) || typeof actual === 'string') {
      if (forbidden.some((v) => actual.includes(v))) {
        diffs.push(mismatch(path, 'forbidden value present', '$notContains'));
      }
    } else {
      diffs.push(mismatch(path, 'expected a string or array for $notContains', '$notContains'));
    }
    return;
  }
  if (isNonemptyStringMatcher(expected)) {
    if (typeof rawActual !== 'string' || rawActual.trim().length === 0) {
      diffs.push(mismatch(path, 'expected a non-empty string', '$nonemptyString'));
    }
    return;
  }
  if (isNonemptyMatcher(expected)) {
    if (isNormalized(actual)) {
      // Normalized tokens/claims are present by construction; the normalizer
      // replaced their value with a marker to avoid comparing drift.
      return;
    }
    if (typeof actual === 'string') {
      if (actual === '') diffs.push(mismatch(path, 'expected a non-empty string', '$nonempty'));
    } else if (Array.isArray(actual)) {
      if (actual.length === 0) diffs.push(mismatch(path, 'expected a non-empty array or string', '$nonempty'));
    } else if (actual !== null && typeof actual === 'object') {
      if (Object.keys(actual).length === 0) diffs.push(mismatch(path, 'expected a non-empty object', '$nonempty'));
    } else {
      diffs.push(mismatch(path, 'expected a non-empty array, string or object', '$nonempty'));
    }
    return;
  }
  if (isIncludesMatcher(expected)) {
    const needle = (expected as { $includes: unknown }).$includes;
    if (typeof actual === 'string') {
      if (!actual.includes(String(needle))) {
        diffs.push(mismatch(path, 'string does not contain the expected substring', '$includes'));
      }
    } else if (Array.isArray(actual)) {
      // Exact membership only: a `$includes` audience assertion must not pass
      // on `["client-a-evil"]` when the expected audience is `client-a`.
      if (!actual.includes(needle)) {
        diffs.push(mismatch(path, 'array does not contain the expected value', '$includes'));
      }
    } else {
      diffs.push(mismatch(path, 'expected a string or array for $includes', '$includes'));
    }
    return;
  }
  if (isRegexMatcher(expected)) {
    const raw = (expected as { $regex: string }).$regex;
    // Substitute captures but escape their text, so a SUT-supplied value can
    // never become regex syntax (ReDoS) — it only ever matches literally.
    const pattern = interpolateRegex(raw, scope);
    if (pattern.length > MAX_REGEX_LENGTH) {
      diffs.push(mismatch(path, 'regex pattern exceeds 512 characters', '$regex'));
      return;
    }
    const regex = compileScenarioRegex(pattern);
    const matches = (value: unknown): boolean => typeof value === 'string' && regex.test(value);
    if (Array.isArray(actual)) {
      if (!actual.some(matches)) {
        diffs.push(mismatch(path, 'no array member matches the expected regex', '$regex'));
      }
    } else if (!matches(actual)) {
      diffs.push(mismatch(path, 'value does not match the expected regex', '$regex'));
    }
    return;
  }
  if (isSchemeOfCaptureMatcher(expected)) {
    const ref = (expected as { $schemeOfCapture: string }).$schemeOfCapture;
    const want = uriScheme(scope?.get(ref));
    const got = uriScheme(actual);
    if (want === undefined) {
      diffs.push(mismatch(path, 'capture is missing or not an absolute URL', '$schemeOfCapture'));
    } else if (got !== want) {
      diffs.push(mismatch(path, 'URL scheme differs from the captured URL scheme'));
    }
    return;
  }
  if (isGtMatcher(expected)) {
    const threshold = (expected as { $gt: number }).$gt;
    if (typeof actual !== 'number') {
      diffs.push(mismatch(path, 'expected a number for $gt', '$gt'));
    } else if (actual <= threshold) {
      diffs.push(mismatch(path, 'value is not > threshold', '$gt'));
    }
    return;
  }
  if (isLtMatcher(expected)) {
    const threshold = (expected as { $lt: number }).$lt;
    if (typeof actual !== 'number') {
      diffs.push(mismatch(path, 'expected a number for $lt', '$lt'));
    } else if (actual >= threshold) {
      diffs.push(mismatch(path, 'value is not < threshold', '$lt'));
    }
    return;
  }
  // Cross-capture strict string inequality. Reads both raw strings directly
  // from the capture scope, bypassing assert-step JSON/number coercion.
  if (isNotEqualCaptureMatcher(expected)) {
    const refs = (expected as { $notEqualCapture: [string, string] }).$notEqualCapture;
    const rawA = scope?.get(refs[0]);
    const rawB = scope?.get(refs[1]);
    if (rawA === undefined || rawB === undefined) {
      diffs.push(mismatch(path, 'capture inequality requires two present captures', '$notEqualCapture'));
    } else if (rawA === rawB) {
      diffs.push(mismatch(path, 'captured values must differ', '$notEqualCapture'));
    }
    return;
  }
  // Cross-capture numeric comparison. Reads both operands from the capture
  // scope, so it works for JWT NumericDate claims that normalizePayload hides.
  const captureCompareKey = isLtCaptureMatcher(expected) ? '$ltCapture' : isGtCaptureMatcher(expected) ? '$gtCapture' : undefined;
  if (captureCompareKey !== undefined) {
    const refs = (expected as Record<string, unknown>)[captureCompareKey] as string[];
    const rawA = scope?.get(refs[0]!);
    const rawB = scope?.get(refs[1]!);
    // Prometheus exposition allows decimal and exponent notation (1.5, 1e+06),
    // so accept any finite JS number rather than integer-only digits.
    const numeric = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;
    const a = rawA !== undefined && numeric.test(rawA.trim()) && Number.isFinite(Number(rawA)) ? Number(rawA) : undefined;
    const b = rawB !== undefined && numeric.test(rawB.trim()) && Number.isFinite(Number(rawB)) ? Number(rawB) : undefined;
    const operator = captureCompareKey === '$ltCapture' ? '<' : '>';
    if (a === undefined || b === undefined) {
      diffs.push(mismatch(path, 'capture comparison requires two finite numeric captures', captureCompareKey));
    } else if (captureCompareKey === '$ltCapture' ? a >= b : a <= b) {
      diffs.push(mismatch(path, `first capture is not ${operator} second capture`, captureCompareKey));
    }
    return;
  }
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual)) {
      diffs.push(mismatch(path, 'expected an array'));
      return;
    }
    if (expected.length !== actual.length) {
      diffs.push({ path, expected: expected.length, actual: actual.length, reason: 'array length differs' });
    }
    const rawItems = Array.isArray(rawActual) ? rawActual : undefined;
    expected.forEach((entry, index) => deepDiff(entry, actual[index], `${path}[${index}]`, diffs, scope, rawItems?.[index]));
    return;
  }
  if (expected !== null && typeof expected === 'object') {
    if (actual === null || typeof actual !== 'object' || Array.isArray(actual)) {
      diffs.push(mismatch(path, 'expected an object'));
      return;
    }
    for (const [key, value] of Object.entries(expected as Record<string, unknown>)) {
      const actualObj = actual as Record<string, unknown>;
      const has = Object.prototype.hasOwnProperty.call(actualObj, key);
      if (isAbsentMatcher(value)) {
        if (has) {
          // `$absent` asserts a secret/credential/private-key member is NOT
          // published (e.g. scenarios/resource/metadata/no-secret-members.yaml).
          // When it is present, the present value is the very material the check
          // exists to keep private, so it must never be echoed into the diff
          // (`diff.actual` flows into the committed conformance report and the
          // docs/ports snapshot). Record only that a forbidden member was present.
          diffs.push({ path: path === '' ? key : `${path}.${key}`, expected: '$absent', actual: ABSENT_REDACTED, reason: 'unexpected field present' });
        }
        continue;
      }
      if (isPresentMatcher(value)) {
        if (!has) {
          diffs.push({ path: path === '' ? key : `${path}.${key}`, expected: '$present', actual: undefined, reason: 'required field absent' });
        }
        continue;
      }
      if (!has && isNotContainsMatcher(value)) {
        // An absent optional field cannot advertise a forbidden value.
        continue;
      }
      if (!has) {
        diffs.push(mismatch(path === '' ? key : `${path}.${key}`, 'missing field'));
        continue;
      }
      const rawObj = rawActual !== null && typeof rawActual === 'object' && !Array.isArray(rawActual)
        ? (rawActual as Record<string, unknown>)
        : undefined;
      const rawValue = rawObj !== undefined && Object.prototype.hasOwnProperty.call(rawObj, key)
        ? rawObj[key]
        : undefined;
      deepDiff(value, actualObj[key], path === '' ? key : `${path}.${key}`, diffs, scope, rawValue);
    }
    return;
  }
  if (expected !== actual) {
    diffs.push(mismatch(path, 'value differs'));
  }
}

/** Decode a percent-encoded component; a malformed escape keeps the raw text so the response can still be asserted on. */
function safeDecode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function parseRedirect(location: string): { location: string; query: Record<string, string>; fragment: Record<string, string> } {
  // Keys come from the SUT's Location header. Null-prototype maps make an
  // `__proto__` query name an ordinary own member instead of prototype pollution.
  const query: Record<string, string> = Object.create(null) as Record<string, string>;
  const fragment: Record<string, string> = Object.create(null) as Record<string, string>;
  const hash = location.indexOf('#');
  const withoutFragment = hash === -1 ? location : location.slice(0, hash);
  const fragmentString = hash === -1 ? '' : location.slice(hash + 1);
  const question = withoutFragment.indexOf('?');
  const queryString = question === -1 ? '' : withoutFragment.slice(question + 1);
  for (const [segment, target] of [
    [queryString, query],
    [fragmentString, fragment],
  ] as const) {
    for (const pair of segment.split('&')) {
      if (pair === '') continue;
      const eq = pair.indexOf('=');
      const key = safeDecode(eq === -1 ? pair : pair.slice(0, eq));
      const value = eq === -1 ? '' : safeDecode(pair.slice(eq + 1).replace(/\+/g, ' '));
      target[key] = value;
    }
  }
  return { location, query, fragment };
}

/** Characters a form-urlencoded value may carry unescaped (plus unreserved `~`); everything else must be %XX. */
const FORM_VALUE = /^(?:[A-Za-z0-9*\-._~+]|%[0-9A-Fa-f]{2})*$/;

/**
 * Check the RAW query value of `key` in `location`: exactly one occurrence, only
 * form-urlencoded characters (reserved characters such as `:` `/` must be
 * percent-encoded), and it decodes to `expected`. Hex case and `+`/%20 are
 * equivalent encodings and are accepted.
 */
function checkFormEncodedQuery(location: string, key: string, expected: string): Diff | undefined {
  const path = `redirect.formEncodedQuery.${key}`;
  const hash = location.indexOf('#');
  const noFragment = hash === -1 ? location : location.slice(0, hash);
  const question = noFragment.indexOf('?');
  const queryString = question === -1 ? '' : noFragment.slice(question + 1);
  const raws: string[] = [];
  for (const pair of queryString.split('&')) {
    if (pair === '') continue;
    const eq = pair.indexOf('=');
    const rawKey = eq === -1 ? pair : pair.slice(0, eq);
    let name: string;
    try {
      name = decodeURIComponent(rawKey.replace(/\+/g, ' '));
    } catch {
      continue;
    }
    if (name === key) raws.push(eq === -1 ? '' : pair.slice(eq + 1));
  }
  if (raws.length === 0) return mismatch(path, 'missing query parameter');
  if (raws.length > 1) return mismatch(path, 'query parameter appears more than once');
  const raw = raws[0] as string;
  if (!FORM_VALUE.test(raw)) {
    return mismatch(path, 'raw value is not form-urlencoded (reserved characters must be percent-encoded)');
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(raw.replace(/\+/g, ' '));
  } catch {
    return mismatch(path, 'raw value is not form-urlencoded (invalid percent escape)');
  }
  if (decoded !== expected) return mismatch(path, 'raw value decodes to a different string');
  return undefined;
}

export function compareResponse(expect: ScenarioExpectation, actual: ActualResponse, scope?: CaptureScope): Diff[] {
  const diffs: Diff[] = [];
  if (expect.status !== undefined && actual.status !== expect.status) {
    diffs.push({
      path: 'status',
      expected: expect.status,
      actual: actual.status,
      reason: 'HTTP status differs',
    });
  }
  if (expect.statusIn !== undefined && !expect.statusIn.includes(actual.status)) {
    diffs.push({
      path: 'status',
      expected: `one of ${expect.statusIn.join(', ')}`,
      actual: actual.status,
      reason: 'HTTP status is not one of the permitted statuses',
    });
  }
  if (expect.statusNot !== undefined && expect.statusNot.includes(actual.status)) {
    diffs.push({
      path: 'status',
      expected: `not one of ${expect.statusNot.join(', ')}`,
      actual: actual.status,
      reason: 'status is forbidden',
    });
  }
  if (expect.redirectNot !== undefined && expect.redirectNot.location !== undefined) {
    const location = actual.redirect?.location ?? headerValue(actual.headers, 'location');
    if (location !== undefined && location === expect.redirectNot.location) {
      diffs.push(mismatch('redirect.location', 'redirected to a forbidden Location'));
    }
  }
  for (const [name, value] of Object.entries(expect.headers ?? {})) {
    if (name === '$anyHeader' && isAnyHeaderCheckSpec(value)) {
      const { checks } = value as { checks: Array<{ header: string } & HeaderCheck> };
      const ok = checks.some((item) => {
        const { header, ...check } = item;
        return headerCheckFailure(check as HeaderCheck, headerValue(actual.headers, header)) === undefined;
      });
      if (!ok) {
        diffs.push(mismatch('headers.$anyHeader', 'no listed header satisfies its semantic check'));
      }
      continue;
    }
    const found = headerValue(actual.headers, name);
    // A matcher object relaxes the exact-value assertion: `$nonempty` requires a
    // non-empty value, `$regex` requires a regex match, and `$headerCheck`
    // applies a named semantic check (e.g. CSP frame-ancestors allowlist).
    // Literal values still compare exactly (post-interpolation).
    if (isNonemptyMatcher(value)) {
      if (found === undefined) {
        diffs.push(mismatch(`headers.${name}`, 'missing header'));
      } else if (found.trim() === '') {
        diffs.push(mismatch(`headers.${name}`, 'header value is empty'));
      }
      continue;
    }
    if (isHeaderCheck(value)) {
      const check = (value as { $headerCheck: HeaderCheck }).$headerCheck;
      const failure = headerCheckFailure(check, found);
      if (failure !== undefined) {
        diffs.push(mismatch(`headers.${name}`, 'semantic header check failed', '$headerCheck'));
      }
      continue;
    }
    if (isRegexMatcher(value)) {
      const raw = (value as { $regex: string }).$regex;
      const pattern = interpolateRegex(raw, scope);
      if (pattern.length > MAX_REGEX_LENGTH) {
        diffs.push(mismatch(`headers.${name}`, 'regex pattern exceeds 512 characters', '$regex'));
        continue;
      }
      const regex = compileScenarioRegex(pattern);
      if (found === undefined) {
        diffs.push(mismatch(`headers.${name}`, 'missing header', '$regex'));
      } else if (!regex.test(found)) {
        diffs.push(mismatch(`headers.${name}`, 'header value does not match regex', '$regex'));
      }
      continue;
    }
    const literal = value as string;
    const expected = scope === undefined ? literal : interpolate(literal, scope);
    if (found === undefined) {
      diffs.push(mismatch(`headers.${name}`, 'missing header'));
    } else if (found !== expected) {
      diffs.push(mismatch(`headers.${name}`, 'header value differs'));
    }
  }

  if (expect.json !== undefined) {
    if (actual.body === undefined) {
      diffs.push(mismatch('body', 'expected a JSON body'));
    } else {
      deepDiff(normalizePayload(interpolateLeaves(expect.json, scope)), normalizePayload(actual.body), '', diffs, scope, actual.body);
    }
  }

  if (expect.redirect !== undefined) {
    const location = actual.redirect?.location ?? headerValue(actual.headers, 'location');
    if (location === undefined) {
      diffs.push(mismatch('redirect.location', 'missing Location header'));
    } else {
      const parsed = actual.redirect ?? parseRedirect(location);
      if (expect.redirect.location !== undefined && parsed.location !== expect.redirect.location) {
        diffs.push(mismatch('redirect.location', 'redirect target differs'));
      }
      if (expect.redirect.locationPrefix !== undefined && !parsed.location.startsWith(expect.redirect.locationPrefix)) {
        diffs.push(mismatch('redirect.location', 'redirect target does not start with the expected prefix'));
      }
      for (const [key, value] of Object.entries(expect.redirect.query ?? {})) {
        const found = ownField(parsed.query, key);
        if (found === undefined) {
          diffs.push(mismatch(`redirect.query.${key}`, 'missing query parameter'));
        } else if (found !== value) {
          diffs.push(mismatch(`redirect.query.${key}`, 'query parameter differs'));
        }
      }
      for (const [key, value] of Object.entries(expect.redirect.formEncodedQuery ?? {})) {
        const diff = checkFormEncodedQuery(parsed.location, key, value);
        if (diff !== undefined) diffs.push(diff);
      }
      for (const [key, value] of Object.entries(expect.redirect.fragment ?? {})) {
        const found = ownField(parsed.fragment, key);
        if (found === undefined) {
          diffs.push(mismatch(`redirect.fragment.${key}`, 'missing fragment parameter'));
        } else if (found !== value) {
          diffs.push(mismatch(`redirect.fragment.${key}`, 'fragment parameter differs'));
        }
      }
    }
  }

  return diffs;
}

/**
 * First `name=value` pair of the `set-cookie` header (case-insensitive
 * lookup), so a later step can replay a session cookie by sending it as a
 * `cookie` request header. This is not a cookie jar: attributes (Path,
 * HttpOnly, ...) are dropped and nothing is replayed automatically.
 */
export function firstCookiePair(headers: Record<string, string>): string | undefined {
  const setCookie = headerValue(headers, 'set-cookie');
  if (setCookie === undefined) return undefined;
  // Multiple Set-Cookie values arrive comma-joined (see http.ts). Take the
  // first cookie entry before stripping that entry's attributes.
  const pair = ((setCookie.split(',')[0] ?? '').split(';')[0] ?? '').trim();
  return pair.includes('=') && !pair.startsWith('=') ? pair : undefined;
}

/**
 * Extract a captured value from a response using `body.x`, `header.x`,
 * `redirect.query.x`, or `jwt.<var>.<header|payload>.<field>` (decode the JWT
 * held in an earlier-captured variable and read a header/payload field).
 * `cookie.first` selects the first `name=value` pair of the `set-cookie`
 * header (see firstCookiePair).
 */
export function captureValue(expression: string, actual: ActualResponse, scope?: CaptureScope): string | undefined {
  const dot = expression.indexOf('.');
  const scope_ = expression.slice(0, dot);
  const rest = expression.slice(dot + 1);
  if (scope_ === 'jwt') {
    // jwt.<sourceVar>.<header|payload>.<field>
    const sourceDot = rest.indexOf('.');
    if (sourceDot === -1 || scope === undefined) return undefined;
    const source = rest.slice(0, sourceDot);
    const partAndField = rest.slice(sourceDot + 1);
    const partDot = partAndField.indexOf('.');
    if (partDot === -1) return undefined;
    const part = partAndField.slice(0, partDot);
    const field = partAndField.slice(partDot + 1);
    if (part !== 'header' && part !== 'payload') return undefined;
    const token = scope.get(source);
    if (token === undefined) return undefined;
    try {
      const segments = decodeJwtSegments(token);
      const value = fieldAt(part === 'header' ? segments.header : segments.payload, field);
      if (value === undefined || value === null) return undefined;
      if (typeof value === 'number' || typeof value === 'boolean') return String(value);
      if (typeof value === 'string') return value;
      // Arrays and objects: JSON-stringify so the capture holds the whole value.
      return JSON.stringify(value);
    } catch {
      return undefined;
    }
  }
  if (scope_ === 'text') {
    if (rest !== 'body') return undefined;
    // JSON responses have no raw `text` (toActualResponse parses them). The
    // alg-agility helper consumes discovery/JWKS bodies as JSON strings, so
    // serialize a parsed JSON body when there is no raw text. Non-JSON
    // responses keep returning their exact raw text.
    if (actual.text !== undefined) return actual.text;
    return actual.body === undefined || actual.body === null ? undefined : JSON.stringify(actual.body);
  }
  if (scope_ === 'cookie') return rest === 'first' ? firstCookiePair(actual.headers) : undefined;
  if (scope_ === 'header') return headerValue(actual.headers, rest);
  if (scope_ === 'redirect') {
    const redirect = actual.redirect ?? (headerValue(actual.headers, 'location') !== undefined ? parseRedirect(headerValue(actual.headers, 'location') as string) : undefined);
    if (redirect === undefined) return undefined;
    const segment = rest.startsWith('query.') ? redirect.query : rest.startsWith('fragment.') ? redirect.fragment : undefined;
    if (segment === undefined) return undefined;
    const key = rest.slice(rest.indexOf('.') + 1);
    const value = ownField(segment, key);
    return typeof value === 'string' ? value : undefined;
  }
  if (scope_ === 'body') {
    if (actual.body === null || typeof actual.body !== 'object') return undefined;
    let current: unknown = actual.body;
    for (const segment of rest.split('.')) {
      if (current === null || typeof current !== 'object' || Array.isArray(current)) return undefined;
      current = ownField(current, segment);
    }
    if (typeof current === 'string') return current;
    if (typeof current === 'number' || typeof current === 'boolean') return String(current);
    return undefined;
  }
  return undefined;
}

export { parseRedirect };

/**
 * Resolve an assertion body against the capture scope.
 *
 * For assert steps, string values in `expect.json` are `{{var}}` references
 * that must be resolved against the scope and parsed as JSON when they look
 * like JSON arrays/objects/numbers. This produces a plain object that
 * compareResponse can work with without needing a live HTTP response.
 */
export function resolveAssertionBody(
  json: Record<string, unknown> | undefined,
  scope: CaptureScope,
): Record<string, unknown> | undefined {
  if (json === undefined) return undefined;
  const resolved: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(json)) {
    if (typeof value === 'string' && value.includes('{{')) {
      const interpolated = interpolate(value, scope);
      // Try to parse as JSON if it looks like an array or object
      const trimmed = interpolated.trimStart();
      if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
        try {
          resolved[key] = JSON.parse(interpolated);
          continue;
        } catch {
          // fall through to string
        }
      }
      // Try to parse as number
      const num = Number(interpolated);
      if (!Number.isNaN(num) && String(num) === interpolated) {
        resolved[key] = num;
        continue;
      }
      resolved[key] = interpolated;
    } else {
      resolved[key] = value;
    }
  }
  return resolved;
}
