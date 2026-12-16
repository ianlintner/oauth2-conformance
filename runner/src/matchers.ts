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
 *   - `{ "$notContains": [v, ...] }` the actual array or string must not include
 *                                 any of the forbidden values (exact membership
 *                                 for arrays, substring for strings).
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

/**
 * Escape regex metacharacters so untrusted text matches literally. `$regex`
 * patterns may reference `{{var}}`; the substituted capture text is escaped
 * here (see `compare.ts`) so a SUT-supplied value can never supply regex
 * syntax, only a literal string to find.
 */
export function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Compile a `$regex` pattern authored in a trusted scenario YAML. The pattern
 * (with any `{{var}}` substitution escape-interpolated by `compare.ts`, so
 * captured text never becomes regex syntax) is bounded to 512 characters
 * before matching SUT responses. The caller is responsible for the bound and
 * the escape-interpolation; a syntax error here throws and fails the step
 * rather than producing an opaque runtime mismatch.
 */
export function compileScenarioRegex(pattern: string): RegExp {
  // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
  return new RegExp(pattern); // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
}

/**
 * Read a single own property from a dotted-path segment. Prototype-chained
 * keys are never followed, so a scenario path cannot reach `Object.prototype`
 * members. Callers must also use null-prototype maps when they write keys
 * derived from untrusted input, so no `__proto__` key can reach this helper.
 */
export function ownField(value: object, key: string): unknown {
  if (key === '__proto__' || key === 'constructor' || key === 'prototype') return undefined;
  return Object.getOwnPropertyDescriptor(value, key)?.value;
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

/** True when `value` is a `{ "$notContains": [X, ...] }` matcher. */
export function isNotContainsMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$notContains') return false;
  const forbidden = (value as Record<string, unknown>).$notContains;
  return Array.isArray(forbidden) && forbidden.length > 0 && forbidden.every((v) => typeof v === 'string');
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
  // RSA / EC / OKP / AKP are the JWS signing key types in scope (RFC 7518 3.1,
  // RFC 8037, RFC 9964).
  return values.length > 0 && values.every((entry) => typeof entry === 'string' && ['RSA', 'EC', 'OKP', 'AKP'].includes(entry));
}

/** True when `value` is a `{ "$rsaModulusBitsAtLeast": { bits, any? } }` matcher. */
export function isRsaModulusMatcher(value: unknown): boolean {
  const key = matcherKey(value);
  if (key !== '$rsaModulusBitsAtLeast') return false;
  const opts = (value as Record<string, unknown>).$rsaModulusBitsAtLeast;
  return opts !== null && typeof opts === 'object' && !Array.isArray(opts)
    && typeof (opts as Record<string, unknown>).bits === 'number'
    && Number.isInteger((opts as Record<string, unknown>).bits as number)
    && ((opts as Record<string, unknown>).bits as number) > 0
    && ((opts as Record<string, unknown>).any === undefined || typeof (opts as Record<string, unknown>).any === 'boolean');
}

/**
 * Decode a base64url JWK modulus and return its exact bit length, or
 * undefined when the modulus is malformed. A JWK modulus is an unsigned
 * big-endian integer with no leading zero byte. Bit length is
 * `8 * (bytes - 1) + bitLengthOf(firstByte)`, which handles non-byte-aligned
 * moduli (e.g. 2049 bits) correctly and fails closed on malformed input.
 */
export function rsaModulusBits(n: unknown): number | undefined {
  if (typeof n !== 'string' || !/^[A-Za-z0-9_-]+$/.test(n)) return undefined;
  const bytes = Buffer.from(n, 'base64url');
  // Reject non-canonical base64url (Buffer silently truncates invalid tails).
  if (bytes.length === 0 || Buffer.from(bytes).toString('base64url') !== n) return undefined;
  const first = bytes[0]!;
  if (first === 0) return undefined;
  // 32 - clz32(first) gives 1..8 significant bits in the leading byte.
  return (bytes.length - 1) * 8 + 32 - Math.clz32(first);
}

/** Semantic, case-insensitive header checks used by hardening scenarios. */
export type HeaderCheck =
  | { check: 'oneOf'; values: string[] }
  | { check: 'frameAncestors'; values: string[] }
  | { check: 'noThirdPartyFetch' }
  | { check: 'bearerChallenge'; forbidError?: boolean; allowBare?: boolean; error?: string };

/** True when `value` is a semantic header-check matcher. */
export function isHeaderCheck(value: unknown): boolean {
  if (matcherKey(value) !== '$headerCheck') return false;
  const spec = (value as Record<string, unknown>).$headerCheck;
  return headerCheckValid(spec);
}

function hasOnlyAllowedKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  return Object.keys(obj).every((k) => allowed.has(k));
}

function headerCheckValid(spec: unknown, allowHeader = false): boolean {
  if (spec === null || typeof spec !== 'object' || Array.isArray(spec)) return false;
  const s = spec as Record<string, unknown>;
  const withHeader = (keys: string[]) => new Set(allowHeader ? ['header', ...keys] : keys);
  if (s.check === 'oneOf' || s.check === 'frameAncestors') {
    return (
      hasOnlyAllowedKeys(s, withHeader(['check', 'values'])) &&
      Array.isArray(s.values) &&
      s.values.length > 0 &&
      s.values.every((v) => typeof v === 'string' && v.length > 0)
    );
  }
  if (s.check === 'bearerChallenge') {
    if (!hasOnlyAllowedKeys(s, withHeader(['check', 'forbidError', 'allowBare', 'error']))) return false;
    const forbidOk = s.forbidError === undefined || typeof s.forbidError === 'boolean';
    const allowBareOk = s.allowBare === undefined || typeof s.allowBare === 'boolean';
    const errorOk = s.error === undefined || (typeof s.error === 'string' && s.error.length > 0);
    return forbidOk && allowBareOk && errorOk && !(s.forbidError !== undefined && s.error !== undefined);
  }
  if (s.check === 'noThirdPartyFetch') {
    return hasOnlyAllowedKeys(s, withHeader(['check']));
  }
  return false;
}

/** True when `value` is an `$anyHeader` spec: a nonempty list of header+check items. */
export function isAnyHeaderCheckSpec(value: unknown): boolean {
  const spec = value;
  if (spec === null || typeof spec !== 'object' || Array.isArray(spec)) return false;
  const s = spec as Record<string, unknown>;
  if (!hasOnlyAllowedKeys(s, new Set(['checks']))) return false;
  return Array.isArray(s.checks) && s.checks.length > 0 && s.checks.every((c) => {
    if (c === null || typeof c !== 'object' || Array.isArray(c)) return false;
    const item = c as Record<string, unknown>;
    return typeof item.header === 'string' && item.header.length > 0 && headerCheckValid(item, true);
  });
}

/**
 * Evaluate a semantic header check against a raw header value.
 * Returns a one-line reason on failure, or undefined when the value satisfies
 * the check. Missing values always fail.
 */
export function headerCheckFailure(check: HeaderCheck, value: string | undefined): string | undefined {
  if (value === undefined) return 'header is missing';
  const lower = value.toLowerCase();
  if (check.check === 'oneOf') {
    // An X-Frame-Options header with a comma-separated list is not a single
    // DENY/SAMEORIGIN directive; RFC 7034 requires one value.
    if (lower.includes(',')) return `expected exactly one of ${check.values.join(', ')}`;
    return check.values.some((v) => v.toLowerCase() === lower) ? undefined : `expected one of ${check.values.join(', ')}`;
  }
  if (check.check === 'frameAncestors') {
    // Parse every frame-ancestors directive. Sources are space-separated and
    // quoted keywords ('none', 'self') or explicit origins. Only the allowed
    // quoted keywords are accepted; wildcards and URLs open framing.
    const directives = lower.split(';').map((d) => d.trim()).filter((d) => d !== '');
    const sources: string[] = [];
    for (const directive of directives) {
      const parts = directive.split(/\s+/);
      if (parts[0] !== 'frame-ancestors') continue;
      sources.push(...parts.slice(1));
    }
    if (sources.length === 0) return "missing frame-ancestors directive with an allowed source";
    const allowed = check.values.map((v) => `'${v.toLowerCase()}'`);
    return sources.every((s) => allowed.includes(s)) ? undefined : `frame-ancestors sources must be only ${allowed.join(', ')}`;
  }
  if (check.check === 'bearerChallenge') {
    return bearerChallengeFailure(value, check);
  }
  // noThirdPartyFetch: every fetch-directive source must be 'self' (or the
  // non-network keywords 'none', 'unsafe-inline', 'unsafe-eval', 'data:' for
  // image/style contexts). Any URL or wildcard source is a third party.
  const fetchDirectives = new Set(['default-src', 'script-src', 'style-src', 'img-src', 'font-src', 'connect-src', 'object-src', 'media-src', 'frame-src', 'child-src', 'worker-src', 'manifest-src']);
  const benign = new Set(["'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", 'data:', 'blob:']);
  const offenders: string[] = [];
  for (const directive of lower.split(';')) {
    const parts = directive.trim().split(/\s+/);
    if (!fetchDirectives.has(parts[0]!)) continue;
    for (const source of parts.slice(1)) {
      if (!benign.has(source)) offenders.push(`${parts[0]} ${source}`);
    }
  }
  return offenders.length === 0 ? undefined : `third-party sources in CSP: ${offenders.join(', ')}`;
}

interface AuthParam {
  name: string;
  value: string;
  quoted: boolean;
}

interface AuthChallenge {
  scheme: string;
  params: AuthParam[];
}

const TCHAR_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]$/;

function parseAuthChallenges(raw: string): { challenges?: AuthChallenge[]; error?: string } {
  const input = raw.replace(/^[ \t]+|[ \t]+$/g, '');
  if (input === '') return { error: 'WWW-Authenticate header is empty' };
  const len = input.length;
  let pos = 0;

  const skipOws = (): number => {
    const start = pos;
    while (pos < len && (input[pos] === ' ' || input[pos] === '\t')) pos++;
    return pos - start;
  };

  const skipSp = (): number => {
    const start = pos;
    while (pos < len && input[pos] === ' ') pos++;
    return pos - start;
  };

  const readToken = (): string => {
    const start = pos;
    while (pos < len && TCHAR_RE.test(input[pos]!)) pos++;
    return input.slice(start, pos);
  };

  const peekIsAuthParam = (): boolean => {
    let p = pos;
    while (p < len && TCHAR_RE.test(input[p]!)) p++;
    if (p === pos) return false;
    while (p < len && (input[p] === ' ' || input[p] === '\t')) p++;
    if (p >= len || input[p] !== '=') return false;
    p++;
    while (p < len && (input[p] === ' ' || input[p] === '\t')) p++;
    // An auth-param value begins with '"' or a token (tchar). Trailing '=' / ',' / EOF
    // indicates token68 padding (e.g. "Negotiate YQ==") or an empty value.
    return p < len && (input[p] === '"' || TCHAR_RE.test(input[p]!));
  };

  const challenges: AuthChallenge[] = [];
  while (pos < len) {
    // RFC 9110 §5.6.1.2: recipients MUST parse and ignore empty list elements.
    while (pos < len && input[pos] === ',') {
      pos++;
      skipOws();
    }
    if (pos >= len) break;

    const scheme = readToken();
    if (scheme === '') return { error: 'malformed auth-scheme in WWW-Authenticate' };
    const spCount = skipSp();
    if (pos === len) {
      challenges.push({ scheme, params: [] });
      break;
    }
    if (input[pos] === '\t') {
      skipOws();
      if (pos === len) {
        challenges.push({ scheme, params: [] });
        break;
      }
      if (input[pos] === ',') {
        if (spCount > 0) {
          // RFC 9110 §5.6.1.2 / §11.3: after required 1*SP, tolerate OWS + leading empty `#auth-param` elements.
          while (pos < len && input[pos] === ',') {
            pos++;
            skipOws();
          }
          if (pos === len || !peekIsAuthParam()) {
            challenges.push({ scheme, params: [] });
            continue;
          }
        } else {
          challenges.push({ scheme, params: [] });
          pos++;
          skipOws();
          continue;
        }
      } else {
        return { error: 'invalid whitespace after auth-scheme in WWW-Authenticate (expected SP)' };
      }
    } else if (spCount > 0 && input[pos] === ',') {
      // RFC 9110 §5.6.1.2 / §11.3: tolerate leading empty elements in `#auth-param`,
      // distinguishing a subsequent auth-param from a sibling challenge.
      while (pos < len && input[pos] === ',') {
        pos++;
        skipOws();
      }
      if (pos === len || !peekIsAuthParam()) {
        challenges.push({ scheme, params: [] });
        continue;
      }
    } else if (input[pos] === ',') {
      challenges.push({ scheme, params: [] });
      pos++;
      skipOws();
      continue;
    } else if (spCount === 0) {
      return { error: 'missing whitespace after auth-scheme in WWW-Authenticate' };
    }

    const params: AuthParam[] = [];
    const seenNames = new Set<string>();
    if (!peekIsAuthParam()) {
      // Non-Bearer schemes may use RFC 9110 token68 credentials:
      // token68 = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
      if (scheme.toLowerCase() === 'bearer') {
        return { error: 'Bearer challenge must use auth-param syntax' };
      }
      const baseStart = pos;
      while (pos < len && /^[A-Za-z0-9\-._~+/]$/.test(input[pos]!)) pos++;
      if (pos === baseStart) return { error: 'malformed challenge parameter in WWW-Authenticate' };
      while (pos < len && input[pos] === '=') pos++;
      skipOws();
      challenges.push({ scheme, params });
      if (pos < len) {
        if (input[pos] !== ',') return { error: 'unexpected trailing characters in WWW-Authenticate' };
        pos++;
        skipOws();
      }
      continue;
    }

    while (pos < len) {
      const name = readToken();
      if (name === '') return { error: 'malformed auth-param name in WWW-Authenticate' };
      skipOws();
      if (pos >= len || input[pos] !== '=') {
        return { error: 'missing = after auth-param name in WWW-Authenticate' };
      }
      pos++;
      skipOws();
      let val = '';
      let quoted = false;
      if (pos < len && input[pos] === '"') {
        quoted = true;
        pos++;
        let closed = false;
        while (pos < len) {
          const ch = input[pos]!;
          const code = ch.charCodeAt(0);
          if ((code < 0x20 && ch !== '\t') || code === 0x7f) {
            return { error: 'invalid control character in quoted-string' };
          }
          if (ch === '\\') {
            pos++;
            if (pos >= len) return { error: 'unterminated escape in quoted-string' };
            const esc = input[pos]!;
            const escCode = esc.charCodeAt(0);
            if ((escCode < 0x20 && esc !== '\t') || escCode === 0x7f) {
              return { error: 'invalid control character in quoted-string escape' };
            }
            val += esc;
            pos++;
            continue;
          }
          if (ch === '"') {
            pos++;
            closed = true;
            break;
          }
          val += ch;
          pos++;
        }
        if (!closed) return { error: 'unterminated quoted-string in WWW-Authenticate' };
      } else {
        val = readToken();
        if (val === '') return { error: 'missing auth-param value in WWW-Authenticate' };
      }
      const lowerName = name.toLowerCase();
      if (seenNames.has(lowerName)) {
        return { error: `duplicate ${lowerName} auth-param in ${scheme} challenge` };
      }
      seenNames.add(lowerName);
      if (lowerName === 'realm' && !quoted) {
        return { error: `realm auth-param in ${scheme} challenge must be a quoted-string` };
      }
      params.push({ name: lowerName, value: val, quoted });
      skipOws();
      if (pos === len) break;
      if (input[pos] !== ',') {
        return { error: 'malformed separator in WWW-Authenticate' };
      }
      while (pos < len && input[pos] === ',') {
        pos++;
        skipOws();
      }
      if (pos === len) break;
      if (!peekIsAuthParam()) break;
    }
    challenges.push({ scheme, params });
  }
  if (challenges.length === 0) return { error: 'WWW-Authenticate header contains no challenges' };
  return { challenges };
}

const RFC6750_NQSCHAR_RE = /^[\x20-\x21\x23-\x5b\x5d-\x7e]+$/;
const RFC6750_NQCHAR_RE = /^[\x21\x23-\x5b\x5d-\x7e]+$/;
const RFC6749_SCOPE_RE = /^[\x21\x23-\x5b\x5d-\x7e]+(?: [\x21\x23-\x5b\x5d-\x7e]+)*$/;
const RFC3986_CHARS_RE = /^[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]+$/;
const RFC3986_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*$/;
const BAD_PERCENT_RE = /%(?![0-9A-Fa-f]{2})/;

function splitUriReferenceParts(value: string): { hierOrRel: string; hasFragment: boolean } | undefined {
  if (!RFC6750_NQCHAR_RE.test(value) || !RFC3986_CHARS_RE.test(value) || BAD_PERCENT_RE.test(value)) {
    return undefined;
  }
  const hashIdx = value.indexOf('#');
  let beforeHash = value;
  let hasFragment = false;
  if (hashIdx !== -1) {
    if (value.indexOf('#', hashIdx + 1) !== -1) return undefined;
    hasFragment = true;
    beforeHash = value.slice(0, hashIdx);
    const fragment = value.slice(hashIdx + 1);
    if (fragment.includes('[') || fragment.includes(']')) return undefined;
  }
  const queryIdx = beforeHash.indexOf('?');
  let hierOrRel = beforeHash;
  if (queryIdx !== -1) {
    hierOrRel = beforeHash.slice(0, queryIdx);
    const query = beforeHash.slice(queryIdx + 1);
    if (query.includes('[') || query.includes(']')) return undefined;
  }
  return { hierOrRel, hasFragment };
}

const RFC3986_USERINFO_RE = /^[A-Za-z0-9\-._~!$&'()*+,;=:%]*$/;

function isValidAuthorityAndPath(afterSlashes: string, allowUserinfo: boolean): boolean {
  if (afterSlashes === '' || afterSlashes.startsWith('/')) return false;
  const slashIdx = afterSlashes.indexOf('/');
  const authority = slashIdx === -1 ? afterSlashes : afterSlashes.slice(0, slashIdx);
  const pathPart = slashIdx === -1 ? '' : afterSlashes.slice(slashIdx);
  if (authority === '' || pathPart.includes('[') || pathPart.includes(']')) return false;
  const atIdx = authority.indexOf('@');
  let hostPort = authority;
  if (atIdx !== -1) {
    if (!allowUserinfo) return false;
    if (authority.indexOf('@', atIdx + 1) !== -1) return false;
    const userinfo = authority.slice(0, atIdx);
    if (!RFC3986_USERINFO_RE.test(userinfo)) return false;
    hostPort = authority.slice(atIdx + 1);
  }
  if (hostPort === '') return false;
  if (hostPort.startsWith('[')) {
    const closeBracket = hostPort.indexOf(']');
    if (closeBracket === -1) return false;
    const afterBracket = hostPort.slice(closeBracket + 1);
    if (afterBracket !== '' && !/^:[0-9]*$/.test(afterBracket)) return false;
  } else {
    if (hostPort.includes('[') || hostPort.includes(']')) return false;
    const colonIdx = hostPort.indexOf(':');
    if (colonIdx !== -1) {
      if (hostPort.indexOf(':', colonIdx + 1) !== -1) return false;
      const host = hostPort.slice(0, colonIdx);
      const port = hostPort.slice(colonIdx + 1);
      if (host === '' || !/^[0-9]*$/.test(port)) return false;
    }
  }
  return true;
}

function isValidHttpUrl(value: string): boolean {
  const parts = splitUriReferenceParts(value);
  if (parts === undefined || parts.hasFragment) return false;
  const { hierOrRel } = parts;
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):(.*)$/.exec(hierOrRel);
  if (schemeMatch === null) return false;
  const scheme = schemeMatch[1]!.toLowerCase();
  const hierPart = schemeMatch[2]! ;
  if ((scheme !== 'https' && scheme !== 'http') || !hierPart.startsWith('//')) return false;
  if (!isValidAuthorityAndPath(hierPart.slice(2), false)) return false;
  try {
    const parsed = new URL(value);
    return (parsed.protocol === 'https:' || parsed.protocol === 'http:') && parsed.hostname !== '';
  } catch {
    return false;
  }
}

function isValidUriReference(value: string): boolean {
  const parts = splitUriReferenceParts(value);
  if (parts === undefined) return false;
  const { hierOrRel } = parts;

  const colonIdx = hierOrRel.indexOf(':');
  const slashIdx = hierOrRel.indexOf('/');
  const hasSchemePrefix = colonIdx !== -1 && (slashIdx === -1 || colonIdx < slashIdx);
  if (hasSchemePrefix) {
    const scheme = hierOrRel.slice(0, colonIdx);
    if (!RFC3986_SCHEME_RE.test(scheme)) return false;
    const hierPart = hierOrRel.slice(colonIdx + 1);
    const lowerScheme = scheme.toLowerCase();
    if (lowerScheme === 'http' || lowerScheme === 'https') {
      if (!hierPart.startsWith('//') || !isValidAuthorityAndPath(hierPart.slice(2), false)) return false;
      try {
        const parsed = new URL(value);
        return parsed.hostname !== '';
      } catch {
        return false;
      }
    }
    if (hierPart.startsWith('//')) {
      const afterSlashes = hierPart.slice(2);
      const pSlash = afterSlashes.indexOf('/');
      const auth = pSlash === -1 ? afterSlashes : afterSlashes.slice(0, pSlash);
      const pathPart = pSlash === -1 ? '' : afterSlashes.slice(pSlash);
      if (pathPart.includes('[') || pathPart.includes(']')) return false;
      if (auth !== '' && !isValidAuthorityAndPath(afterSlashes, true)) return false;
      return URL.canParse(value);
    }
    if (hierPart.includes('[') || hierPart.includes(']')) return false;
    return URL.canParse(value);
  }

  if (hierOrRel.startsWith('//')) {
    if (!isValidAuthorityAndPath(hierOrRel.slice(2), true)) return false;
    return URL.canParse('https:' + value);
  }
  if (hierOrRel.includes('[') || hierOrRel.includes(']')) return false;
  return URL.canParse(value, 'https://uri-reference.invalid');
}

function bearerChallengeFailure(
  value: string,
  check: Extract<HeaderCheck, { check: 'bearerChallenge' }>,
): string | undefined {
  const parsed = parseAuthChallenges(value);
  if (parsed.error !== undefined) return parsed.error;
  const bearers = (parsed.challenges ?? []).filter((c) => c.scheme.toLowerCase() === 'bearer');
  if (bearers.length === 0) return 'missing Bearer challenge in WWW-Authenticate';

  if (bearers.length > 1) {
    // RFC 9110 §11.5 permits multiple challenges with the same scheme when each has a distinct realm.
    const realms = new Set<string>();
    for (const bearer of bearers) {
      const realm = bearer.params.find((p) => p.name === 'realm');
      if (realm === undefined) {
        return 'multiple Bearer challenges require distinct realm auth-params';
      }
      if (realms.has(realm.value)) {
        return 'duplicate realm across multiple Bearer challenges';
      }
      realms.add(realm.value);
    }
  }

  for (const bearer of bearers) {
    if (check.allowBare !== true && bearer.params.length === 0) {
      return 'Bearer challenge must include at least one auth-param';
    }
    const seen = new Set<string>();
    for (const param of bearer.params) {
      if (seen.has(param.name)) {
        return `duplicate ${param.name} auth-param in Bearer challenge`;
      }
      seen.add(param.name);
      if (param.name === 'scope' && !RFC6749_SCOPE_RE.test(param.value)) {
        return 'Bearer challenge scope contains invalid syntax';
      }
      if ((param.name === 'error' || param.name === 'error_description') && !RFC6750_NQSCHAR_RE.test(param.value)) {
        return `Bearer challenge ${param.name} contains invalid characters`;
      }
      if (param.name === 'error_uri' && !isValidUriReference(param.value)) {
        return 'Bearer challenge error_uri must be a valid URI-reference';
      }
      if (param.name === 'resource_metadata' && !isValidHttpUrl(param.value)) {
        return 'Bearer challenge resource_metadata must be a valid HTTP(S) URL';
      }
    }
    if (
      check.forbidError === true &&
      (seen.has('error') || seen.has('error_description') || seen.has('error_uri'))
    ) {
      return 'Bearer challenge must not include error, error_description, or error_uri param';
    }
    if (check.error !== undefined) {
      const errorParam = bearer.params.find((p) => p.name === 'error');
      if (errorParam === undefined) {
        return `Bearer challenge missing error="${check.error}"`;
      }
      if (errorParam.value !== check.error) {
        return `Bearer challenge error must be "${check.error}"`;
      }
    }
  }
  return undefined;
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
