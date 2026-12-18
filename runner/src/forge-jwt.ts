/**
 * Generic forged-JWT helper for RFC 8725 scenario coverage.
 *
 * Given a compact JWT captured from a scenario response (or supplied directly)
 * plus a `mode`, produce a forged compact JWS for negative conformance tests.
 * Every key used to sign a forgery is ephemeral, generated per invocation; no
 * private key material is ever read from scenario YAML.
 *
 * Modes:
 *  - `alg_none`: drop the signature and declare `alg: none`.
 *  - `hs_with_public_key`: re-sign with HS256 using the SUT's published RSA
 *    modulus bytes (or an EC point) as the HMAC secret (key/algorithm confusion).
 *    `with.jwks` accepts a JWKS object, or `with.jwks_uri` a relative path that
 *    the helper fetches through the scenario's SUT client.
 *  - `inject_jwk`: generate an ephemeral RSA key, sign with it and embed its
 *    *public* JWK in the `jwk` header (RFC 8725 §3.7 self-contained key).
 *  - `inject_jku` / `inject_x5u`: set the corresponding header to an
 *    attacker-controlled URL (`with.url`, required).
 *  - `typ`: change only the header `typ` (`with.typ`, required).
 *  - `claims`: merge `with.claims` over the captured claims.
 *
 * The helper deliberately does not try to make the forgery valid: RFC 8725
 * coverage is about the SUT rejecting it. It fails closed when its inputs are
 * malformed or a required option is missing.
 */
import { createHmac, generateKeyPairSync, sign } from 'node:crypto';
import { interpolate } from './scenario.js';
import { loadConfiguredClientKey } from './signing-key.js';
import type { ActualResponse } from './compare.js';
import type { HelperContext } from './runner.js';

const MODES = ['alg_none', 'hs_with_public_key', 'inject_jwk', 'inject_jku', 'inject_x5u', 'typ', 'claims'] as const;
type Mode = (typeof MODES)[number];

function requireString(value: unknown, name: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`forge-jwt: with.${name} must be a nonempty string`);
  }
  return value;
}

function decodeSegment(segment: string, label: string): Record<string, unknown> {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) throw new Error(`forge-jwt: malformed JWT ${label}`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
  } catch {
    throw new Error(`forge-jwt: malformed JWT ${label}`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`forge-jwt: malformed JWT ${label}`);
  }
  return parsed as Record<string, unknown>;
}

function encode(value: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

/** Return the key bytes an HS256 confusion attack would use for a published key. */
function publicKeyBytes(key: Record<string, unknown>): Buffer | undefined {
  const n = key.n;
  if (typeof n === 'string' && n.length > 0) {
    const bytes = Buffer.from(n, 'base64url');
    if (bytes.length > 0) return bytes;
  }
  // For EC keys the uncompressed point is the x || y coordinate pair.
  const x = key.x;
  const y = key.y;
  if (typeof x === 'string' && x.length > 0 && typeof y === 'string' && y.length > 0) {
    return Buffer.concat([Buffer.from([4]), Buffer.from(String(x), 'base64url'), Buffer.from(String(y), 'base64url')]);
  }
  return undefined;
}

/** Resolve a runner-held client public JWK for `hs_with_public_key` confusion (never private fields). */
function resolveClientPublicJwk(context: HelperContext, clientKid: string): Record<string, string> {
  const store = context.signingKeys;
  if (store === undefined) throw new Error(`forge-jwt: client key '${clientKid}' is not configured (no runner signing-key store)`);
  const configured = loadConfiguredClientKey(store, clientKid);
  if (configured !== undefined) return configured.publicJwk;
  for (const prefix of ['__signing_key:', '__rsa_signing_key:']) {
    const stored = store.get(`${prefix}${clientKid}`);
    if (stored === undefined) continue;
    const jwk = JSON.parse(stored) as Record<string, unknown>;
    const kty = jwk.kty;
    if (kty === 'EC') return { kty: 'EC', crv: String(jwk.crv ?? ''), x: String(jwk.x ?? ''), y: String(jwk.y ?? '') };
    if (kty === 'RSA') return { kty: 'RSA', n: String(jwk.n ?? ''), e: String(jwk.e ?? '') };
  }
  throw new Error(`forge-jwt: client key '${clientKid}' is not configured`);
}

async function resolveJwks(context: HelperContext): Promise<{ keys: Record<string, unknown>[] }> {
  const direct = context.with.jwks;
  if (direct !== undefined && typeof direct === 'object' && direct !== null) {
    return direct as { keys: Record<string, unknown>[] };
  }
  const uri = requireString(context.with.jwks_uri, 'jwks_uri');
  if (!uri.startsWith('/') || uri.startsWith('//')) {
    throw new Error('forge-jwt: with.jwks_uri must be a same-origin relative path');
  }
  const response = await context.send({ method: 'GET', url: uri, headers: {} });
  if (response.status !== 200) throw new Error(`forge-jwt: JWKS fetch returned status ${response.status}`);
  const body = typeof response.body === 'string' ? JSON.parse(response.body) : response.body;
  if (body === null || typeof body !== 'object' || !Array.isArray((body as { keys?: unknown }).keys)) {
    throw new Error('forge-jwt: JWKS response has no keys array');
  }
  return body as { keys: Record<string, unknown>[] };
}

export async function forgeJwt(context: HelperContext): Promise<ActualResponse> {
  const modeRaw = context.with.mode;
  if (typeof modeRaw !== 'string' || !(MODES as readonly string[]).includes(modeRaw)) {
    throw new Error(`forge-jwt: with.mode must be one of ${MODES.join(', ')}`);
  }
  const mode = modeRaw as Mode;
  const token = interpolate(requireString(context.with.token, 'token'), context.scope);
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('forge-jwt: malformed JWT (expected three segments)');
  const [headerPart = '', payloadPart = '', signaturePart = ''] = parts;
  const header = decodeSegment(headerPart, 'header');
  const claims = decodeSegment(payloadPart, 'payload');

  if (mode === 'alg_none') {
    header.alg = 'none';
    // A compact JWS has no `signature` header member; alg:none is signalled
    // solely by `alg` and an empty third segment.
    return { status: 200, headers: {}, body: { jwt: `${encode(header)}.${encode(claims)}.` } };
  }

  if (mode === 'hs_with_public_key') {
    let key: Record<string, unknown>;
    let kid: string | undefined;
    const clientKidRaw = context.with.client_kid;
    if (clientKidRaw !== undefined) {
      // client_kid takes strict precedence: never call resolveJwks, never fall
      // back to with.jwks / with.jwks_uri on a miss.
      const clientKid = interpolate(requireString(clientKidRaw, 'client_kid'), context.scope);
      if (clientKid.trim() === '') throw new Error('forge-jwt: with.client_kid must be a nonempty string');
      key = resolveClientPublicJwk(context, clientKid);
      kid = typeof header.kid === 'string' ? header.kid : clientKid;
    } else {
      const jwks = await resolveJwks(context);
      kid = typeof header.kid === 'string' ? header.kid : undefined;
      const found = (kid !== undefined ? jwks.keys.find((k) => k.kid === kid) : undefined) ?? jwks.keys[0];
      if (found === undefined) throw new Error('forge-jwt: no JWKS key available for HS confusion');
      key = found;
    }
    const secret = publicKeyBytes(key);
    if (secret === undefined) throw new Error('forge-jwt: JWKS key has no usable public key bytes');
    header.alg = 'HS256';
    if (kid !== undefined) header.kid = kid;
    const signingInput = `${encode(header)}.${encode(claims)}`;
    const signature = createHmac('sha256', secret).update(signingInput).digest('base64url');
    return { status: 200, headers: {}, body: { jwt: `${signingInput}.${signature}`, kid } };
  }

  if (mode === 'inject_jwk' || mode === 'inject_jku' || mode === 'inject_x5u') {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    if (mode === 'inject_jwk') header.jwk = publicKey.export({ format: 'jwk' });
    else header[mode === 'inject_jku' ? 'jku' : 'x5u'] = interpolate(requireString(context.with.url, 'url'), context.scope);
    const signingInput = `${encode(header)}.${encode(claims)}`;
    const signature = sign('RSA-SHA256', Buffer.from(signingInput), privateKey).toString('base64url');
    return { status: 200, headers: {}, body: { jwt: `${signingInput}.${signature}` } };
  }

  if (mode === 'typ') header.typ = requireString(context.with.typ, 'typ');
  if (mode === 'claims') {
    const overrides = context.with.claims;
    if (overrides === null || typeof overrides !== 'object' || Array.isArray(overrides)) {
      throw new Error('forge-jwt: with.claims must be an object');
    }
    Object.assign(claims, overrides);
  }

  // Header-only and claims-only forgeries keep the original signature bytes
  // verbatim; re-encoding already-base64url text would mangle them and make
  // rejection possible purely because the JWS is malformed.
  return { status: 200, headers: {}, body: { jwt: `${encode(header)}.${encode(claims)}.${signaturePart}` } };
}
