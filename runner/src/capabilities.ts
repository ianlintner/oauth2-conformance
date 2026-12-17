/**
 * SUT interface v2 capability preflight (contract/sut-interface.md section 7).
 *
 * GET /conformance/capabilities is validated with the same JSON Schema/Ajv
 * setup as the repository's data files, then cross-checked against the
 * harness-supplied --sut-config. Every failure is reported through the result
 * object: the runner never throws for a SUT, network or schema failure.
 */

import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { Ajv2020 } from 'ajv/dist/2020.js';
import type { ValidateFunction } from 'ajv/dist/2020.js';
import addFormatsModule from 'ajv-formats';
import type { TransportOptions } from './http.js';
import type { SutRuntime } from './sut-runtime.js';

export interface CheckCapabilitiesOptions extends TransportOptions {
  schemaPath?: string;
}

export interface CapabilitiesCheckResult {
  ok: boolean;
  baseUrl: string;
  interfaceVersion: number | null;
  capabilities: string[];
  mismatches: string[];
  schemaErrors: string[];
  error?: string;
}

interface Advertised {
  interface_version?: unknown;
  capabilities?: unknown;
  mtls?: { base_url?: unknown } | unknown;
  instances?: unknown;
  [key: string]: unknown;
}

const CAPABILITY_PATH = '/conformance/capabilities';

function originOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  try {
    return new URL(value).origin;
  } catch {
    return undefined;
  }
}

function schemaErrorText(validate: ValidateFunction, data: unknown): string[] {
  if (validate(data)) return [];
  return (validate.errors ?? [])
    .map((error) => `${error.instancePath === '' ? '/' : error.instancePath} ${error.message ?? 'is invalid'}`);
}

async function loadValidator(schemaPath: string): Promise<ValidateFunction> {
  const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
  (addFormatsModule as unknown as (instance: Ajv2020) => void)(ajv);
  const schema = JSON.parse(await readFile(schemaPath, 'utf8')) as object;
  return ajv.compile(schema);
}

/** Cross-check every configured SUT-backed capability against the advertisement. */
export function crossCheckConfig(advertised: Advertised, advertisedCapabilities: string[], sut: SutRuntime): string[] {
  const mismatches: string[] = [];
  const available = new Set(advertisedCapabilities);
  const require = (name: string, configured: string): void => {
    if (!available.has(name)) mismatches.push(`--sut-config ${configured} requires advertised capability '${name}'`);
  };

  if (sut.mtls !== undefined) {
    require('mtls', 'mtls');
    if (typeof (advertised.mtls as { base_url?: unknown } | undefined)?.base_url === 'string') {
      const advertisedOrigin = originOf((advertised.mtls as { base_url: unknown }).base_url);
      if (advertisedOrigin === undefined || advertisedOrigin !== originOf(sut.mtls.baseUrl)) {
        mismatches.push(`mtls.base_url origin ${sut.mtls.baseUrl} is not advertised by the SUT`);
      }
    }
  }
  if (sut.instances !== undefined) {
    require('multi-instance', 'instances');
    const advertisedOrigins = Array.isArray(advertised.instances)
      ? advertised.instances.map(originOf)
      : [];
    if (advertisedOrigins.some((value) => value === undefined)) {
      mismatches.push('advertised instances contains a malformed URL');
    } else {
      const unique = new Set(advertisedOrigins as string[]);
      if (unique.size < 2) mismatches.push('advertised instances must contain at least two distinct origins');
      for (const configured of Object.values(sut.instances)) {
        if (!unique.has(originOf(configured) ?? '')) {
          mismatches.push(`configured instance ${configured} is not advertised by the SUT`);
        }
      }
    }
  }
  if (sut.restart !== undefined) require('restart', 'restart');
  if (sut.mockIdp !== undefined) require('provider-base-url-configurable', 'mockIdp');
  if (sut.stepUpAcrLogin !== undefined) require('step-up-acr-login', 'stepUpAcrLogin');
  if (sut.stepUpProtectedResource !== undefined) require('step-up-protected-resource', 'stepUpProtectedResource');
  if (sut.rotateSigningKey !== undefined) require('key-rotation', 'rotateSigningKey');
  if (sut.algAgility !== undefined) require('alg-agility', 'algAgility');
  if (sut.pqDefault !== undefined) require('pq-default', 'pqDefault');
  return mismatches;
}

/** Fetch, validate and cross-check GET /conformance/capabilities. Never throws. */
export async function checkCapabilities(
  baseUrl: string,
  sutConfig?: SutRuntime,
  options?: CheckCapabilitiesOptions,
): Promise<CapabilitiesCheckResult> {
  const result: CapabilitiesCheckResult = {
    ok: false,
    baseUrl,
    interfaceVersion: null,
    capabilities: [],
    mismatches: [],
    schemaErrors: [],
  };
  const fetchImpl = options?.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options?.timeoutMs ?? 10_000);
  let response: Response;
  try {
    const base = baseUrl.endsWith('/') ? baseUrl.slice(0, -1) : baseUrl;
    response = await fetchImpl(`${base}${CAPABILITY_PATH}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'manual',
      signal: controller.signal,
    });
  } catch {
    clearTimeout(timeout);
    result.error = 'capabilities: SUT did not answer /conformance/capabilities';
    return result;
  }
  let text: string;
  try {
    if (response.status !== 200) {
      result.error = `capabilities: SUT answered ${response.status} to ${CAPABILITY_PATH}`;
      return result;
    }
    text = await response.text();
  } finally {
    clearTimeout(timeout);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    result.error = 'capabilities: SUT returned invalid JSON';
    return result;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    result.error = 'capabilities: SUT returned a non-object JSON document';
    return result;
  }
  const advertised = parsed as Advertised;
  result.interfaceVersion = typeof advertised.interface_version === 'number' ? advertised.interface_version : null;

  const schemaPath = options?.schemaPath
    ?? fileURLToPath(new URL('../../schemas/sut-capabilities.schema.json', import.meta.url));
  try {
    const validate = await loadValidator(schemaPath);
    result.schemaErrors.push(...schemaErrorText(validate, parsed));
  } catch (cause) {
    // A missing/unreadable schema is a preflight failure, not a usage error.
    result.schemaErrors.push(`capabilities schema unavailable: ${cause instanceof Error ? cause.message : String(cause)}`);
  }
  if (advertised.interface_version !== 2
      && !result.schemaErrors.some((entry) => entry.includes('interface_version'))) {
    result.schemaErrors.push(`interface_version must be 2 (got ${String(advertised.interface_version)})`);
  }
  const advertisedMtls = advertised.mtls as { base_url?: unknown } | undefined;
  if (typeof advertisedMtls?.base_url === 'string' && originOf(advertisedMtls.base_url) === undefined) {
    result.schemaErrors.push('mtls.base_url is not a valid URL');
  }
  if (Array.isArray(advertised.instances)) {
    if (advertised.instances.some((value) => originOf(value) === undefined)) {
      result.schemaErrors.push('instances contains a malformed URL');
    }
  }

  if (Array.isArray(advertised.capabilities)) {
    result.capabilities = advertised.capabilities.filter((value): value is string => typeof value === 'string');
  }
  if (sutConfig !== undefined && result.schemaErrors.length === 0) {
    result.mismatches = crossCheckConfig(advertised, result.capabilities, sutConfig);
  }
  result.ok = result.schemaErrors.length === 0 && result.mismatches.length === 0 && result.error === undefined;
  return result;
}

/** Single source of truth for preflight output, used by both CLI commands. */
export function formatCapabilitiesReport(result: CapabilitiesCheckResult, json: boolean): { stream: 'stdout' | 'stderr'; text: string } {
  if (json) {
    return {
      stream: 'stdout',
      text: JSON.stringify({
        ok: result.ok,
        baseUrl: result.baseUrl,
        interfaceVersion: result.interfaceVersion,
        capabilities: result.capabilities,
        mismatches: result.mismatches,
        schemaErrors: result.schemaErrors,
        ...(result.error !== undefined ? { error: result.error } : {}),
      }),
    };
  }
  if (result.ok) {
    return {
      stream: 'stdout',
      text: `capabilities: OK (v2: ${result.capabilities.length > 0 ? result.capabilities.join(', ') : 'none'})`,
    };
  }
  return {
    stream: 'stderr',
    text: [
      'capabilities: FAIL',
      ...(result.error !== undefined ? [`- ${result.error}`] : []),
      ...result.schemaErrors.map((entry) => `- ${entry}`),
      ...result.mismatches.map((entry) => `- ${entry}`),
    ].join('\n'),
  };
}
