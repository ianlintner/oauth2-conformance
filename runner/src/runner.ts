/**
 * Scenario execution engine.
 *
 * Ported from typescript-oauth2-server `src/conformance/runner.ts` (@d1999bf)
 * with the same reporting shape (per-scenario outcome plus structured diffs),
 * generalized to:
 *  - black-box HTTP execution against a base URL (see ./http.ts);
 *  - ordered multi-step scenarios with `{{var}}` captures;
 *  - `draft` and `reference-deviation` scenarios: they still execute (so one
 *    that starts passing is visible) but a failure is recorded as `deferred`
 *    rather than `fail`, and only `stable` scenarios affect the verdict.
 *
 * A run in which no stable scenario executed must never report `pass`: an
 * empty run is not conformance evidence.
 */

import { compareResponse, captureValue, type Diff } from './compare.js';
import { formEntries, interpolate, type Scenario, type ScenarioStep } from './scenario.js';
import { encodeForm, resolveUrl, sendRequest, type TransportOptions } from './http.js';
import { StepFailure } from './step-failure.js';
import { decodeJwtSegments } from './jwt.js';
import { scenarioInProfile } from './profile.js';
import { REQUIREMENT_LEVELS, type RequirementLevel } from './requirement.js';
import { preloadClientKeys } from './signing-key.js';

export interface ScenarioResult {
  id: string;
  title?: string;
  profile: string;
  status: Scenario['status'];
  requirements: string[];
  outcome: 'pass' | 'fail' | 'deferred';
  diffs: Diff[];
  note?: string;
  steps: number;
  error?: string;
}

export interface RunReport {
  contract: string;
  implementation: string;
  profile: string;
  startedAt: string;
  finishedAt: string;
  executed: number;
  passed: number;
  failed: number;
  deferred: number;
  verdict: 'pass' | 'fail';
  results: ScenarioResult[];
}

export interface RunOptions extends TransportOptions {
  baseUrl: string;
  implementation: string;
  contract: string;
  /** Only run scenarios in this profile. */
  profile?: string;
  /** Only run scenarios whose requirements intersect this list. */
  only?: string[];
  /** Run helpers keyed by `use` name. */
  helpers?: Record<string, ScenarioHelper>;
  /**
   * Requirement ID -> level, used to decide whether a failing scenario gates
   * the profile verdict. A scenario whose requirements are all SHOULD / SHOULD
   * NOT / MAY is a recommendation or optional policy: when it fails it is still
   * reported, but it must not fail the profile (which matches the "only MUST
   * and MUST NOT entries gate a pass" rule the profiles document). Omit to
   * treat every requirement as gating (the historical behaviour).
   */
  requirementLevels?: ReadonlyMap<string, RequirementLevel>;
  /** Optional SUT interface v2 runtime (instances, restart hook, mTLS listener). */
  sut?: import('./sut-runtime.js').SutRuntime;
}

export interface HelperContext {
  send(request: { method: string; url: string; headers: Record<string, string>; body?: string }): Promise<import('./compare.js').ActualResponse>;
  scope: Map<string, string>;
  with: Record<string, unknown>;
  /** Run-wide login sessions (loginPath\0username\0password -> cookie), shared by every scenario in one run. */
  sessions?: Map<string, string>;
  /**
   * Run-wide, runner-owned signing-key store. Deliberately NOT the scenario
   * `scope`: private signing material must never be capturable, interpolatable,
   * assertable, or serialized into a report diff. Signing helpers mint and
   * reuse keys here, keyed by a `kid` slot, and publish only the public JWK.
   */
  signingKeys?: Map<string, string>;
  /**
   * Scenario-scope variable names captured from an actual HTTP response during
   * THIS run's scenario execution (i.e. a capture on a `request` step, not on a
   * `use` helper output nor a harness-supplied value). The pq-default provenance
   * check uses this to bind its documents to the SUT under test rather than a
   * literal or helper-forged value.
   */
  httpCaptures?: Set<string>;
  /** Primary SUT base URL (readiness polling by `sut-restart`). */
  baseUrl?: string;
  /** SUT interface v2 runtime supplied by the harness; absent capabilities fail closed. */
  sut?: import('./sut-runtime.js').SutRuntime;
  /** Live local back-channel receiver started by the CLI when configured. */
  logoutReceiver?: import('./logout-receiver.js').LogoutReceiver;
  /** Live runner-owned mock IdP (contract section 7.10), when configured. */
  mockIdp?: import('./mock-idp.js').MockIdp;
  /** Register a per-scenario cleanup (e.g. reset a stateful SUT toggle). Re-registering a key replaces the previous cleanup. */
  registerCleanup?: (key: string, fn: () => Promise<void>) => void;
  /** Drop a registered cleanup when the scenario explicitly reset the toggle itself. */
  clearCleanup?: (key: string) => void;
}

export type ScenarioHelper = (context: HelperContext) => Promise<import('./compare.js').ActualResponse>;

export function selectScenarios(scenarios: Scenario[], options: RunOptions): Scenario[] {
  return scenarios.filter((scenario) => {
    if (scenario.status === 'retired') return false;
    if (options.profile !== undefined && !scenarioInProfile(scenario, options.profile)) {
      return false;
    }
    if (options.only !== undefined && options.only.length > 0) {
      return scenario.requirements.some((requirement) => options.only?.includes(requirement));
    }
    return true;
  });
}

/** Resolve a request body/headers/query, failing on unbound variables. */
function buildRequest(
  step: ScenarioStep,
  scope: Map<string, string>,
): { method: string; url: string; headers: Record<string, string>; body?: string } {
  if (step.request === undefined) throw new Error(`step ${step.id} has no request`);
  const request = step.request;
  const headers: Record<string, string> = {};
  for (const [key, value] of Object.entries(request.headers ?? {})) {
    headers[key] = interpolate(value, scope);
  }
  const url = new URL(resolveUrl('http://placeholder.invalid', request.path));
  for (const entry of formEntries(request.query)) {
    url.searchParams.append(entry.name, interpolate(entry.value, scope));
  }
  const request_ = {
    method: request.method,
    path: `${url.pathname}${url.search}`,
  };
  return { method: request_.method, url: request_.path, headers };
}

/**
 * Decide whether a failing scenario gates the profile verdict. A scenario is
 * gating unless every one of its requirements is a recommendation or optional
 * policy (SHOULD / SHOULD NOT / MAY). When `requirementLevels` is not supplied
 * the behaviour is the historical one: every failure gates. A requirement the
 * level map does not name is treated as gating (fail closed).
 */
function scenarioGatesVerdict(scenario: Scenario, levels: ReadonlyMap<string, RequirementLevel> | undefined): boolean {
  if (levels === undefined) return true;
  if (scenario.requirements.length === 0) return true;
  return scenario.requirements.some((requirement) => {
    const level = levels.get(requirement);
    return level === undefined || !REQUIREMENT_LEVELS.includes(level) || (level !== 'SHOULD' && level !== 'SHOULD NOT' && level !== 'MAY');
  });
}

export async function runScenarios(scenarios: Scenario[], options: RunOptions): Promise<RunReport> {
  const startedAt = new Date().toISOString();
  const selected = selectScenarios(scenarios, options);
  const results: ScenarioResult[] = [];
  const sessions = new Map<string, string>();
  // Runner-owned signing-key store: separate from every scenario capture scope
  // so private key material can never leak into a report diff (see #3).
  const signingKeys = new Map<string, string>();
  preloadClientKeys(signingKeys, options.sut?.clientKeys);

  for (const scenario of selected) {
    const missingConfig = (scenario.requiresConfig ?? []).filter((key) => options.sut?.[key] === undefined);
    if (missingConfig.length > 0) {
      const prefix = scenario.note !== undefined ? `${scenario.note} ` : '';
      results.push({
        id: scenario.id,
        ...(scenario.title !== undefined ? { title: scenario.title } : {}),
        profile: options.profile ?? scenario.profile,
        status: scenario.status,
        requirements: scenario.requirements,
        outcome: 'deferred',
        diffs: [],
        note: `${prefix}Deferred: requires --sut-config ${missingConfig.join(', ')} (not applicable unless this deployment mode is explicitly configured).`,
        steps: 0,
      });
      continue;
    }
    const scope = new Map<string, string>();
    // Names captured from actual HTTP responses this scenario (vs helper output
    // or harness-supplied values): the pq-default provenance check rejects any
    // document reference that is not bound to such a capture.
    const httpCaptures = new Set<string>();
    // Harness-supplied exposition family names are scenario variables, not
    // SUT claims: the contract defines metric behaviour, not family names.
    for (const [key, value] of Object.entries(options.sut?.metrics ?? {})) {
      if (typeof value === 'string') scope.set(`metrics.${key}`, value);
    }
    const diffs: Diff[] = [];
    let steps = 0;
    let error: string | undefined;
    // Stateful SUT toggles registered by helpers must be reset before the next
    // scenario starts, even when a step throws and breaks the steps loop.
    const cleanups = new Map<string, () => Promise<void>>();

    try {
    stepsLoop: for (const step of scenario.steps) {
      const repetitions = step.repeat ?? 1;
      for (let iteration = 0; iteration < repetitions; iteration += 1) {
        try {
          let actual: import('./compare.js').ActualResponse;
          // HTTP request steps (with a `request`) capture directly from the SUT
          // response; `use` helpers and assert-only steps do not. Only the former
          // count as SUT-response provenance for the pq-default check.
          const capturedFromHttp = step.use === undefined && step.assert === undefined;
        if (step.use !== undefined) {
          const helper = options.helpers?.[step.use];
          if (helper === undefined) {
            error = `unknown step helper: ${step.use}`;
            throw new Error(error);
          }
          actual = await helper({
            send: (request) =>
              sendRequest(
                { ...request, url: resolveUrl(options.baseUrl, request.url) },
                options,
              ),
            scope,
            with: step.with ?? {},
            sessions,
            signingKeys,
            httpCaptures,
            baseUrl: options.baseUrl,
            ...(options.sut !== undefined ? { sut: options.sut } : {}),
            ...(options.sut?.logoutReceiverInstance !== undefined ? { logoutReceiver: options.sut.logoutReceiverInstance } : {}),
            ...(options.sut?.mockIdpInstance !== undefined ? { mockIdp: options.sut.mockIdpInstance } : {}),
            registerCleanup: (key, fn) => { cleanups.set(key, fn); },
            clearCleanup: (key) => { cleanups.delete(key); },
          });
        } else if (step.assert !== undefined) {
          // Assert-only step: no HTTP request. Build a synthetic response so
          // the shared compareResponse path can score the assertion against
          // the capture scope (see the `step.assert` block below).
          actual = { status: 200, headers: {}, body: {} };
        } else {
          const request = buildRequest(step, scope);
          const headers = { ...request.headers };
          let body: string | undefined;
          if (step.request?.form !== undefined) {
            body = encodeForm(formEntries(step.request.form).map(({ name, value }) => ({ name, value: interpolate(value, scope) })));
            headers['content-type'] ??= 'application/x-www-form-urlencoded';
          } else if (step.request?.json !== undefined) {
            body = JSON.stringify(
              JSON.parse(interpolate(JSON.stringify(step.request.json), scope)) as unknown,
            );
            headers['content-type'] ??= 'application/json';
          }
          actual = await sendRequest(
            {
              method: request.method,
              url: resolveUrl(options.baseUrl, request.url),
              headers,
              ...(body !== undefined ? { body } : {}),
            },
            options,
          );
        }
        steps += 1;

        if (step.expect !== undefined) {
          diffs.push(...compareResponse(step.expect, actual, scope).map((diff) => ({ ...diff, path: `${step.id}.${diff.path}` })));
        }
        for (const [name, expression] of Object.entries(step.capture ?? {})) {
          const value = captureValue(expression, actual, scope);
          if (value === undefined) {
            diffs.push({ path: `${step.id}.capture.${name}`, expected: expression, actual: undefined, reason: 'capture expression found no value' });
          } else {
            scope.set(name, value);
            if (capturedFromHttp) httpCaptures.add(name);
          }
        }
        if (step.assert !== undefined) {
          const assertExpect = step.assert;
          let actualBody: Record<string, unknown> = {};

          // Resolve source: if `jwt.<var>.payload`, decode the JWT's payload.
          const source = step.source ?? '';
          if (source.startsWith('jwt.')) {
            const parts = source.split('.');
            if (parts.length >= 3 && parts[2] === 'payload') {
              const varName = parts[1]!;
              const token = scope.get(varName);
              if (token !== undefined) {
                try {
                  actualBody = decodeJwtSegments(token).payload as Record<string, unknown>;
                } catch {
                  diffs.push({
                    path: `${step.id}.source`,
                    expected: `jwt.${varName}.payload`,
                    actual: undefined,
                    reason: `failed to decode JWT from ${varName}`,
                  });
                }
              } else {
                diffs.push({
                  path: `${step.id}.source`,
                  expected: `jwt.${varName}.payload`,
                  actual: undefined,
                  reason: `variable ${varName} not in scope`,
                });
              }
            }
          } else {
            // Build actual from scope keys; parse JSON/numbers.
            for (const [key] of Object.entries(assertExpect.json ?? {})) {
              const raw = scope.get(key);
              if (raw !== undefined) {
                const trimmed = raw.trimStart();
                if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
                  try { actualBody[key] = JSON.parse(raw); } catch { actualBody[key] = raw; }
                } else {
                  const num = Number(raw);
                  actualBody[key] = (!Number.isNaN(num) && String(num) === raw) ? num : raw;
                }
              }
            }
          }

          const resolvedExpect: Record<string, unknown> = {};
          for (const [key, value] of Object.entries(assertExpect.json ?? {})) {
            resolvedExpect[key] = typeof value === 'string'
              ? interpolate(value, scope, () => '')
              : value;
          }
          const expectWithResolved = {
            ...assertExpect,
            // An assert-only step has no live HTTP response; its synthetic
            // status satisfies the comparison default (200).
            status: assertExpect.status ?? 200,
            json: resolvedExpect,
          };
          const fakeResponse: import('./compare.js').ActualResponse = {
            status: 200,
            headers: {},
            body: actualBody,
          };
          diffs.push(
            ...compareResponse(expectWithResolved, fakeResponse, scope).map((diff) => ({
              ...diff,
              path: `${step.id}.${diff.path}`,
            })),
          );
        }
      } catch (cause) {
        // Exceptions can carry URLs, request bodies or response snippets. Only
        // emit categories we construct ourselves, never an exception message.
        error ??= StepFailure.diagnostic(cause);
        diffs.push({ path: step.id, expected: '<step completes>', actual: undefined, reason: `step threw: ${error}` });
        break stepsLoop;
      }
      }
    }
    } finally {
      // LIFO: the most recently enabled toggle is reset first. Every registered
      // cleanup runs even when an earlier one fails.
      for (const [key, cleanup] of [...cleanups.entries()].reverse()) {
        try {
          await cleanup();
        } catch (cause) {
          const teardownError = StepFailure.diagnostic(cause instanceof StepFailure ? cause : new StepFailure('teardown'));
          error ??= teardownError;
          diffs.push({ path: `${scenario.id}.teardown.${key}`, expected: '2xx teardown', actual: undefined, reason: `teardown threw: ${teardownError}` });
        }
      }
    }

    const rawOutcome: ScenarioResult['outcome'] = diffs.length === 0 ? 'pass' : 'fail';
    // Only `stable` scenarios can fail the build. A failing `draft` or
    // `reference-deviation` scenario is still reported, as `deferred`. A
    // `stable` scenario whose requirements are all recommendations or optional
    // policy (SHOULD / SHOULD NOT / MAY) failing its checks is likewise
    // reported and kept visible, but as `deferred` rather than `fail` so it
    // does not gate the profile verdict (matching the "only MUST and MUST NOT
    // entries gate a pass" rule the profiles document).
    const deferred =
      rawOutcome === 'fail' &&
      (scenario.status !== 'stable' || !scenarioGatesVerdict(scenario, options.requirementLevels));
    const outcome = deferred ? 'deferred' : rawOutcome;
    results.push({
      id: scenario.id,
      ...(scenario.title !== undefined ? { title: scenario.title } : {}),
      // Label the result with the profile it was selected under, so a shared
      // scenario runs for different profiles remain distinct in aggregation.
      profile: options.profile ?? scenario.profile,
      status: scenario.status,
      requirements: scenario.requirements,
      outcome,
      diffs,
      ...(scenario.note !== undefined ? { note: scenario.note } : {}),
      steps,
      ...(error !== undefined ? { error } : {}),
    });
  }

  const executed = results.length;
  const passed = results.filter((result) => result.outcome === 'pass').length;
  const failed = results.filter((result) => result.outcome === 'fail').length;
  const deferred = results.filter((result) => result.outcome === 'deferred').length;

  // A run in which no stable scenario executed is not evidence of conformance.
  const stableExecuted = results.filter((result) => result.status === 'stable' && result.steps > 0).length;

  return {
    contract: options.contract,
    implementation: options.implementation,
    profile: options.profile ?? '*',
    startedAt,
    finishedAt: new Date().toISOString(),
    executed,
    passed,
    failed,
    deferred,
    verdict: failed === 0 && stableExecuted > 0 ? 'pass' : 'fail',
    results,
  };
}
