/**
 * SUT interface v2 runtime configuration (contract/sut-interface.md section 7).
 *
 * The harness, not a scenario, supplies everything here: scenario files can name
 * a capability (`use: sut-restart`) but can never choose which program to
 * execute or which private key to present. A capability that is not configured
 * makes its helper fail closed, so a scenario that needs it stays deferred
 * instead of passing vacuously.
 */

import { createHash, createPrivateKey, X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import type { LogoutReceiver } from './logout-receiver.js';
import type { MockIdp } from './mock-idp.js';

export interface MockIdpConfig {
  /** Loopback origin the SUT's provider base URL points at, e.g. `http://127.0.0.1:8098`. */
  origin: string;
}

export interface LogoutReceiverConfig {
  /** Loopback origin the SUT is seeded with, e.g. `http://127.0.0.1:8099`. */
  origin: string;
  /** Path of the back-channel logout URI. Default `/backchannel-logout`. */
  path?: string;
}

export interface SutRestartConfig {
  /** Executable run directly (no shell) with `OAUTH2_CONFORMANCE_BASE_URL` in its env. */
  command: string;
  /** Readiness path polled after the command exits. Default `/health`. */
  readyPath?: string;
  /** Upper bound for command + readiness. Default 60000. */
  readyTimeoutMs?: number;
  pollIntervalMs?: number;
}

export interface MtlsClientCert {
  /** PEM certificate chain presented to the SUT. */
  cert: string;
  /** PEM private key; stays in the runner process and is never output. */
  key: string;
}

export interface MtlsConfig {
  /** `https://host:port` of the SUT's mTLS listener. */
  baseUrl: string;
  /** PEM trust anchor(s) for the SUT's server certificate. Default: system trust. */
  ca?: string;
  clients: Record<string, MtlsClientCert>;
}

/** Supported client private-key signing algorithms (runner-side assertion/JAR). */
export type ClientSigningAlg = 'ES256' | 'ES384' | 'ES512' | 'RS256' | 'RS384' | 'RS512' | 'PS256' | 'PS384' | 'PS512' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';

export interface ClientSigningKeyConfig {
  /** PKCS#8 PEM of the validated private KeyObject; never exposed in scope/reports. */
  keyPem: string;
  /** Public-only JWK subset (EC: kty/crv/x/y; RSA: kty/n/e; AKP: kty/alg/pub). */
  publicJwk: Record<string, string>;
  /** Optional declared algorithm, validated against key kty/crv/alg. */
  alg?: ClientSigningAlg;
}

/**
 * Exposition-family names for the operations §3 metric scenarios.
 *
 * The contract defines metric *behaviour* (a status-class counter, a duration
 * histogram, a failed-authentication counter) but not the family names a port
 * chooses. The harness supplies them here; scenarios reference the semantic
 * keys as `{{metrics.<key>}}`, so a spec-correct port is not failed for using
 * different names. Missing keys fail closed as unbound variables.
 */
export interface SutMetricsConfig {
  requestsTotal?: string;
  requestsByStatusClass?: string;
  statusClassLabel?: string;
  successStatusClass?: string;
  durationBucket?: string;
  durationCount?: string;
  failedAuthentications?: string;
}

export interface SutRuntime {
  /** name -> origin of each SUT process sharing one store (`request-on-instance`). */
  instances?: Record<string, string>;
  restart?: SutRestartConfig;
  mtls?: MtlsConfig;
  /** Harness-supplied loopback receiver config (contract section 7.8). */
  logoutReceiver?: LogoutReceiverConfig;
  /** Live listener started by the CLI for that config; not parsed from YAML. */
  logoutReceiverInstance?: LogoutReceiver;
  /** Harness-supplied mock IdP origin (contract section 7.10). */
  mockIdp?: MockIdpConfig;
  /** Live mock IdP started by the CLI; not parsed from YAML. */
  mockIdpInstance?: MockIdp;
  /** Harness-supplied exposition family names (contract section 7.7). */
  metrics?: SutMetricsConfig;
  /** Harness-supplied `step-up-acr-login` config (contract section 7.12); presence enables `login-and-authorize` `with.acr`. */
  stepUpAcrLogin?: { acrField: string };
  /** Harness-supplied `step-up-protected-resource` endpoint (contract section 7.13). */
  stepUpProtectedResource?: { path: string };
  /** Harness-supplied `key-rotation` control endpoint (contract section 7.14). */
  rotateSigningKey?: { path: string };
  /** Presence enables the `check-alg-jwks` helper (contract section 7.15); no companion fields. */
  algAgility?: Record<string, never>;
  /** Presence enables the `check-alg-jwks` with.require_pq_default assertion (contract section 7.16); no companion fields. */
  pqDefault?: Record<string, never>;
  /** Runner-only opt-in asserting the deployment uses unbound refresh-token rotation for public clients (RFC 9700 §2.2.2 rotation branch). */
  publicRefreshRotation?: Record<string, never>;
  /** Preloaded registered client signing keys (contract 7.7); private material stays in the runner process. */
  clientKeys?: Record<string, ClientSigningKeyConfig>;
}

/** RFC 8705 `x5t#S256`: base64url SHA-256 of the DER certificate, no padding. */
export function x5tS256(pem: string): string {
  let der: Buffer;
  try {
    der = new X509Certificate(pem).raw;
  } catch (cause) {
    throw new Error(`x5t#S256: input is not a PEM certificate (${cause instanceof Error ? cause.message : String(cause)})`, { cause });
  }
  return createHash('sha256').update(der).digest('base64url');
}

const TOP_KEYS = ['instances', 'restart', 'mtls', 'logoutReceiver', 'mockIdp', 'metrics', 'stepUpAcrLogin', 'stepUpProtectedResource', 'rotateSigningKey', 'algAgility', 'pqDefault', 'publicRefreshRotation', 'clientKeys'];

/** Prometheus exposition identifier grammars (metric family vs label name). */
const METRIC_NAME = /^[a-zA-Z_:][a-zA-Z0-9_:]*$/;
const LABEL_NAME = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

const METRICS_KEYS = [
  'requestsTotal',
  'requestsByStatusClass',
  'statusClassLabel',
  'successStatusClass',
  'durationBucket',
  'durationCount',
  'failedAuthentications',
] as const;

function parseMetrics(value: unknown): SutMetricsConfig {
  const raw = obj(value, 'metrics');
  exactKeys(raw, [...METRICS_KEYS], 'metrics');
  const out: SutMetricsConfig = {};
  for (const key of METRICS_KEYS) {
    if (raw[key] === undefined) continue;
    const text = nonEmpty(raw[key], `metrics.${key}`);
    const pattern = key === 'statusClassLabel' ? LABEL_NAME : key === 'successStatusClass' ? undefined : METRIC_NAME;
    if (pattern !== undefined && !pattern.test(text)) {
      throw new TypeError(`metrics.${key} must be a valid Prometheus ${key === 'statusClassLabel' ? 'label' : 'metric'} name`);
    }
    Object.assign(out, { [key]: text });
  }
  return out;
}

function obj(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new TypeError(`${label} must be an object`);
  return value as Record<string, unknown>;
}

function exactKeys(value: Record<string, unknown>, allowed: string[], label: string): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) throw new TypeError(`${label}: unknown key "${key}"`);
  }
}

function nonEmpty(value: unknown, label: string): string {
  if (typeof value !== 'string' || value === '') throw new TypeError(`${label} must be a nonempty string`);
  return value;
}

function positiveInt(value: unknown, label: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) throw new TypeError(`${label} must be a positive integer`);
  return value;
}

const CLIENT_SIGNING_ALGS = ['ES256', 'ES384', 'ES512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;

const EC_CRVS = ['P-256', 'P-384', 'P-521'] as const;
const PEM_PRIVATE_KEY = /-----BEGIN (?:ENCRYPTED )?(?:RSA |EC )?PRIVATE KEY-----/;
const badKey = (kid: string): TypeError => new TypeError(`sut-config: clientKeys.${kid} keyFile is not a valid private key`);

/** Load and validate one `clientKeys.<kid>` entry, returning PKCS#8 PEM + public-only JWK (+ optional alg). */
async function parseClientKey(keyPem: string, declaredAlg: string | undefined, kid: string): Promise<{ keyPem: string; publicJwk: Record<string, string>; alg?: ClientSigningAlg }> {
  const trimmed = keyPem.trim();
  let keyObject: ReturnType<typeof createPrivateKey>;
  try {
    if (trimmed.startsWith('{')) {
      const jwk = JSON.parse(trimmed) as Record<string, unknown>;
      if (typeof jwk !== 'object' || jwk === null || Array.isArray(jwk) || !('d' in jwk) && !('priv' in jwk)) throw badKey(kid);
      keyObject = createPrivateKey({ key: jwk, format: 'jwk' });
    } else {
      if (!PEM_PRIVATE_KEY.test(trimmed)) throw badKey(kid);
      keyObject = createPrivateKey(trimmed);
    }
  } catch (cause) {
    if (cause instanceof TypeError && cause.message.startsWith('sut-config: clientKeys.')) throw cause;
    throw badKey(kid);
  }
  if (keyObject.type !== 'private') throw badKey(kid);

  const jwk = keyObject.export({ format: 'jwk' }) as Record<string, unknown>;
  const kty = jwk.kty;
  const err = (what: string): TypeError => new TypeError(`sut-config: clientKeys.${kid} keyFile ${what}`);
  let publicJwk: Record<string, string>;
  let akpAlg: string | undefined;

  if (kty === 'EC') {
    const crv = jwk.crv;
    if (typeof crv !== 'string' || !(EC_CRVS as readonly string[]).includes(crv)) throw err('uses an unsupported EC curve');
    publicJwk = { kty: 'EC', crv, x: String(jwk.x ?? ''), y: String(jwk.y ?? '') };
  } else if (kty === 'RSA') {
    const bits = (keyObject.asymmetricKeyDetails as { modulusLength?: number } | undefined)?.modulusLength;
    if (bits === undefined || bits < 2048) throw err('RSA modulus must be at least 2048 bits');
    publicJwk = { kty: 'RSA', n: String(jwk.n ?? ''), e: String(jwk.e ?? '') };
  } else if (kty === 'AKP') {
    akpAlg = typeof jwk.alg === 'string' && jwk.alg !== '' ? jwk.alg : keyObject.asymmetricKeyType?.toUpperCase();
    if (akpAlg !== 'ML-DSA-44' && akpAlg !== 'ML-DSA-65' && akpAlg !== 'ML-DSA-87') throw err('uses an unsupported ML-DSA algorithm');
    publicJwk = { kty: 'AKP', alg: akpAlg, pub: String(jwk.pub ?? '') };
  } else {
    throw err('uses an unsupported key type');
  }

  // A declared alg (or the AKP implicit alg) must exactly match the key matrix.
  const e = declaredAlg ?? (kty === 'AKP' ? akpAlg : undefined);
  if (e !== undefined) {
    if (!(CLIENT_SIGNING_ALGS as readonly string[]).includes(e)) throw err('alg is not a supported client signing algorithm');
    const ecCurve = kty === 'EC' ? jwk.crv : undefined;
    const rsa = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'].includes(e);
    const mldsa = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'].includes(e);
    const matches = (e === 'ES256' && ecCurve === 'P-256') || (e === 'ES384' && ecCurve === 'P-384') || (e === 'ES512' && ecCurve === 'P-521') || (rsa && kty === 'RSA') || (mldsa && kty === 'AKP' && akpAlg === e);
    if (!matches) throw err(`alg ${e} is incompatible with key type ${kty}`);
  }

  return { keyPem: keyObject.export({ format: 'pem', type: 'pkcs8' }).toString(), publicJwk, ...(declaredAlg !== undefined ? { alg: declaredAlg as ClientSigningAlg } : {}) };
}

/** Parse the additive `clientKeys` map (contract 7.7); only public material or the PEM reaches the runtime object. */
async function parseClientKeys(value: unknown, baseDir: string): Promise<Record<string, ClientSigningKeyConfig>> {
  const entries = Object.entries(obj(value, 'clientKeys'));
  if (entries.length === 0) throw new TypeError('clientKeys must name at least one key');
  const out: Record<string, ClientSigningKeyConfig> = {};
  for (const [kid, entryValue] of entries) {
    if (kid === '') throw new TypeError('clientKeys: kid must be a nonempty string');
    const entry = obj(entryValue, `clientKeys.${kid}`);
    exactKeys(entry, ['keyFile', 'alg'], `clientKeys.${kid}`);
    const keyFile = await readFile(path.resolve(baseDir, nonEmpty(entry.keyFile, `clientKeys.${kid}.keyFile`)), 'utf8');
    out[kid] = await parseClientKey(keyFile, entry.alg === undefined ? undefined : nonEmpty(entry.alg, `clientKeys.${kid}.alg`), kid);
  }
  return out;
}

function origin(value: unknown, label: string, protocols: string[], what: string): string {
  const text = nonEmpty(value, label);
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new TypeError(`${label} must be ${what}`);
  }
  if (!protocols.includes(url.protocol)) throw new TypeError(`${label} must be ${what}`);
  if ((url.pathname !== '/' && url.pathname !== '') || url.search !== '' || url.hash !== '' || url.username !== '' || url.password !== '') {
    throw new TypeError(`${label} must be an origin (scheme://host[:port]) with no path, query or credentials`);
  }
  return url.origin;
}

/**
 * Parse the harness-supplied SUT config (JSON or YAML) and read the referenced
 * PEM files. Relative paths resolve against `baseDir` (the config's directory).
 */
export async function parseSutConfig(text: string, baseDir: string): Promise<SutRuntime> {
  const root = obj(parseYaml(text) ?? {}, 'sut config');
  exactKeys(root, TOP_KEYS, 'sut config');
  const out: SutRuntime = {};

  if (root.instances !== undefined) {
    const raw = obj(root.instances, 'instances');
    const instances: Record<string, string> = {};
    for (const [name, value] of Object.entries(raw)) {
      instances[name] = origin(value, `instances.${name}`, ['http:', 'https:'], 'an http(s) URL');
    }
    if (Object.keys(instances).length === 0) throw new TypeError('instances must name at least one instance');
    out.instances = instances;
  }

  if (root.restart !== undefined) {
    const raw = obj(root.restart, 'restart');
    exactKeys(raw, ['command', 'readyPath', 'readyTimeoutMs', 'pollIntervalMs'], 'restart');
    const readyPath = raw.readyPath === undefined ? undefined : nonEmpty(raw.readyPath, 'restart.readyPath');
    if (readyPath !== undefined && (!readyPath.startsWith('/') || readyPath.startsWith('//'))) throw new TypeError('restart.readyPath must start with /');
    out.restart = {
      command: path.resolve(baseDir, nonEmpty(raw.command, 'restart.command')),
      ...(readyPath !== undefined ? { readyPath } : {}),
      ...(raw.readyTimeoutMs !== undefined ? { readyTimeoutMs: positiveInt(raw.readyTimeoutMs, 'restart.readyTimeoutMs') } : {}),
      ...(raw.pollIntervalMs !== undefined ? { pollIntervalMs: positiveInt(raw.pollIntervalMs, 'restart.pollIntervalMs') } : {}),
    };
  }

  if (root.mtls !== undefined) {
    const raw = obj(root.mtls, 'mtls');
    exactKeys(raw, ['baseUrl', 'caFile', 'clients'], 'mtls');
    const baseUrl = (() => {
      const text_ = nonEmpty(raw.baseUrl, 'mtls.baseUrl');
      if (!text_.startsWith('https://')) throw new TypeError('mtls.baseUrl must be an https URL');
      return origin(text_, 'mtls.baseUrl', ['https:'], 'an https URL');
    })();
    const clients: Record<string, MtlsClientCert> = {};
    for (const [name, value] of Object.entries(obj(raw.clients ?? {}, 'mtls.clients'))) {
      const client = obj(value, `mtls.clients.${name}`);
      exactKeys(client, ['certFile', 'keyFile'], `mtls.clients.${name}`);
      clients[name] = {
        cert: await readFile(path.resolve(baseDir, nonEmpty(client.certFile, `mtls.clients.${name}.certFile`)), 'utf8'),
        key: await readFile(path.resolve(baseDir, nonEmpty(client.keyFile, `mtls.clients.${name}.keyFile`)), 'utf8'),
      };
    }
    out.mtls = {
      baseUrl,
      ...(raw.caFile !== undefined ? { ca: await readFile(path.resolve(baseDir, nonEmpty(raw.caFile, 'mtls.caFile')), 'utf8') } : {}),
      clients,
    };
  }

  if (root.logoutReceiver !== undefined) {
    const raw = obj(root.logoutReceiver, 'logoutReceiver');
    exactKeys(raw, ['origin', 'path'], 'logoutReceiver');
    const configured = origin(raw.origin, 'logoutReceiver.origin', ['http:'], 'an http loopback URL');
    const url = new URL(configured);
    if (!['127.0.0.1', 'localhost'].includes(url.hostname)) {
      throw new TypeError('logoutReceiver.origin must use a loopback host supported by the receiver (127.0.0.1 or localhost)');
    }
    const receiverPath = raw.path === undefined ? '/backchannel-logout' : nonEmpty(raw.path, 'logoutReceiver.path');
    if (!receiverPath.startsWith('/') || receiverPath.startsWith('//')) {
      throw new TypeError('logoutReceiver.path must start with a single /');
    }
    out.logoutReceiver = { origin: configured, path: receiverPath };
  }

  if (root.mockIdp !== undefined) {
    const raw = obj(root.mockIdp, 'mockIdp');
    exactKeys(raw, ['origin'], 'mockIdp');
    const configured = origin(raw.origin, 'mockIdp.origin', ['http:'], 'an http loopback URL');
    const url = new URL(configured);
    if (!['127.0.0.1', 'localhost'].includes(url.hostname)) {
      throw new TypeError('mockIdp.origin must use a loopback host supported by the runner (127.0.0.1 or localhost)');
    }
    out.mockIdp = { origin: configured };
  }

  if (root.metrics !== undefined) out.metrics = parseMetrics(root.metrics);

  if (root.stepUpAcrLogin !== undefined) {
    const raw = obj(root.stepUpAcrLogin, 'stepUpAcrLogin');
    exactKeys(raw, ['acrField'], 'stepUpAcrLogin');
    out.stepUpAcrLogin = { acrField: raw.acrField === undefined ? 'acr' : nonEmpty(raw.acrField, 'stepUpAcrLogin.acrField') };
  }

  if (root.stepUpProtectedResource !== undefined) {
    const raw = obj(root.stepUpProtectedResource, 'stepUpProtectedResource');
    exactKeys(raw, ['path'], 'stepUpProtectedResource');
    const resourcePath = nonEmpty(raw.path, 'stepUpProtectedResource.path');
    if (!resourcePath.startsWith('/') || resourcePath.startsWith('//')) {
      throw new TypeError('stepUpProtectedResource.path must start with a single /');
    }
    out.stepUpProtectedResource = { path: resourcePath };
  }

  if (root.rotateSigningKey !== undefined) {
    const raw = obj(root.rotateSigningKey, 'rotateSigningKey');
    exactKeys(raw, ['path'], 'rotateSigningKey');
    const keyPath = nonEmpty(raw.path, 'rotateSigningKey.path');
    if (!keyPath.startsWith('/') || keyPath.startsWith('//')) {
      throw new TypeError('rotateSigningKey.path must start with a single /');
    }
    out.rotateSigningKey = { path: keyPath };
  }

  if (root.algAgility !== undefined) {
    exactKeys(obj(root.algAgility, 'algAgility'), [], 'algAgility');
    out.algAgility = {};
  }

  if (root.pqDefault !== undefined) {
    exactKeys(obj(root.pqDefault, 'pqDefault'), [], 'pqDefault');
    out.pqDefault = {};
  }

  if (root.publicRefreshRotation !== undefined) {
    exactKeys(obj(root.publicRefreshRotation, 'publicRefreshRotation'), [], 'publicRefreshRotation');
    out.publicRefreshRotation = {};
  }

  if (root.clientKeys !== undefined) {
    out.clientKeys = await parseClientKeys(root.clientKeys, baseDir);
  }
  return out;
}
