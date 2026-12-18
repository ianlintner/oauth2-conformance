/**
 * RFC 9101 JAR request-object signing helper (`use: request-object`).
 *
 * Returns `{ request, kid, jwk }`. Header `kid` is emitted by default (RFC 8725
 * §3.10); `jwk` is opt-in via `with.embed_jwk: true`. The same key-lookup and
 * alg-selection contract as `client-assertion` applies (shared in that module).
 *
 * `with` arguments (string values may use `{{var}}`):
 * - `client_id` (required): default `iss`, `sub`, `client_id`; `iss`/`sub` overridable.
 * - `aud`: defaults to `context.baseUrl` or `http://localhost:8080`.
 * - `nonce`, `redirect_uri`, `response_type`, `scope`, `state`, `code_challenge`,
 *   `code_challenge_method`, `authorization_details`: claims carried verbatim.
 * - `exp`: RELATIVE seconds offset (default 300; `0` means exp === iat;
 *   negative values create expired-JAR negative controls).
 * - `kid`, `alg`, `key_kty`, `ephemeral`, `require_configured`, `embed_jwk`,
 *   `tamper` (`bad_sig` | `alg_none` | `wrong_sig_length`), `omit`.
 */
import { randomUUID } from 'node:crypto';
import { b64url, signWithKey, truncateSignature } from './signing-key.js';
import { boolEmbed, OMITTABLE, selectSigningKey, signingHeader, str } from './client-assertion.js';
import type { HelperContext } from './runner.js';

const TAMPER = ['bad_sig', 'alg_none', 'wrong_sig_length'] as const;

export async function requestObject(context: HelperContext): Promise<import('./compare.js').ActualResponse> {
  const helper = 'request-object';
  const with_ = context.with;
  const clientId = str(context, 'client_id');
  if (clientId === undefined) throw new Error(`${helper}: with.client_id is required`);

  const omit = with_.omit ?? [];
  if (!Array.isArray(omit) || omit.some((entry) => !(OMITTABLE as readonly unknown[]).includes(entry))) {
    throw new Error(`${helper}: with.omit entries must be among ${OMITTABLE.join(', ')}`);
  }
  const tamper = with_.tamper;
  if (tamper !== undefined && !(TAMPER as readonly unknown[]).includes(tamper)) {
    throw new Error(`${helper}: with.tamper must be one of ${TAMPER.join(', ')}`);
  }
  const expOffset = with_.exp === undefined ? 300 : with_.exp;
  if (typeof expOffset !== 'number' || !Number.isFinite(expOffset)) {
    throw new Error(`${helper}: with.exp must be a finite number (relative seconds)`);
  }

  const kid = str(context, 'kid') ?? 'request-object';
  const store = context.signingKeys;
  if (store === undefined) throw new Error(`${helper}: no runner signing-key store (HelperContext.signingKeys) is configured`);
  const { key, headerAlg, signingAlg } = selectSigningKey(store, helper, kid, context, tamper as string | undefined);

  const now = Math.floor(Date.now() / 1000);
  const claims: Record<string, unknown> = {
    iss: str(context, 'iss') ?? clientId,
    sub: str(context, 'sub') ?? clientId,
    aud: str(context, 'aud') ?? context.baseUrl ?? 'http://localhost:8080',
    client_id: clientId,
    iat: now,
    exp: Math.floor(now + expOffset),
    jti: str(context, 'jti') ?? randomUUID(),
  };
  const nonce = str(context, 'nonce');
  if (nonce !== undefined) claims.nonce = nonce;

  for (const name of ['redirect_uri', 'response_type', 'scope', 'state', 'code_challenge', 'code_challenge_method'] as const) {
    const value = str(context, name);
    if (value !== undefined) claims[name] = value;
  }
  const rawDetails = str(context, 'authorization_details');
  if (rawDetails !== undefined) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawDetails);
    } catch {
      throw new Error(`${helper}: with.authorization_details must be a JSON array string`);
    }
    if (!Array.isArray(parsed)) throw new Error(`${helper}: with.authorization_details must be a JSON array string`);
    claims.authorization_details = parsed;
  }
  for (const name of omit as string[]) delete claims[name];

  const typ = str(context, 'typ') ?? 'oauth-authz-req+jwt';
  const header = signingHeader(headerAlg, key.publicJwk, kid, boolEmbed(context, helper), typ, omit as string[]);
  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  let signature = signWithKey(key.privateKey, signingAlg, signingInput);
  if (tamper === 'alg_none' || headerAlg === 'none') return { status: 200, headers: {}, body: { request: `${signingInput}.`, kid, jwk: key.publicJwk } };
  if (tamper === 'bad_sig') signature = signature.startsWith('A') ? `B${signature.slice(1)}` : `A${signature.slice(1)}`;
  if (tamper === 'wrong_sig_length') signature = truncateSignature(signature);
  return { status: 200, headers: {}, body: { request: `${signingInput}.${signature}`, kid, jwk: key.publicJwk } };
}
