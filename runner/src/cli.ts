/**
 * Conformance runner CLI.
 *
 * Subcommands (each exits non-zero on a real failure so CI can gate on them):
 *   run       execute scenarios against a base URL, write a JSON report
 *   validate  load every data file, proving schemas and cross-references agree
 *   coverage  print the requirement/scenario coverage matrix
 *   status    generate (or --check) docs/STATUS.md from the checked-out contract
 *   refresh-ports  refresh docs/ports and docs/reports from a local --from dir
 *
 * Ported from typescript-oauth2-server `src/conformance/cli.ts` (@d1999bf).
 */

import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadProfiles, loadRequirements, loadScenarios } from './loader.js';
import { buildCoverage, renderCoverage } from './coverage.js';
import { runScenarios, type RunReport } from './runner.js';
import { dpopProof } from './dpop.js';
import { forgeJwt } from './forge-jwt.js';
import { clientAssertion } from './client-assertion.js';
import { requestObject } from './request-object.js';
import { prometheusSample } from './prometheus.js';
import { deviceVerify, loginAndAuthorize, logout } from './helpers.js';
import { verifyJws } from './verify-jws.js';
import { checkAlgJwks } from './alg-agility.js';
import { sleep } from './sleep.js';
import { advanceClock, dpopNonceMode, mockIdpAuthorize, mtlsRequest, requestOnInstance, rotateSigningKey, stepUpProtectedResource, storageFault, sutRestart, x5tThumbprint } from './sut-helpers.js';
import { parseSutConfig } from './sut-runtime.js';
import { startLogoutReceiver } from './logout-receiver.js';
import { startMockIdp, type MockIdp } from './mock-idp.js';
import { readLogoutToken, frontchannelCapture } from './logout-helpers.js';
import { validateRepository, validateReport } from './schema-validate.js';
import { refreshPorts } from './refresh-ports.js';
import { parseContractRef } from './manifest.js';
import { computeContractStatus, computePortStatus, parsePortManifest, renderStatus, type PortManifest, type PortReport } from './status-report.js';

interface ParsedArgs {
  command: string;
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const [command = 'help', ...rest] = argv;
  const flags: Record<string, string | boolean> = {};
  for (let index = 0; index < rest.length; index += 1) {
    const token = rest[index] as string;
    if (!token.startsWith('--')) throw new Error(`unexpected argument: ${token}`);
    const name = token.slice(2);
    const next = rest[index + 1];
    if (next === undefined || next.startsWith('--')) {
      flags[name] = true;
    } else {
      flags[name] = next;
      index += 1;
    }
  }
  return { command, flags };
}

function stringFlag(flags: Record<string, string | boolean>, name: string, fallback?: string): string {
  const value = flags[name];
  if (typeof value === 'string') return value;
  if (value === true) throw new Error(`--${name} requires a value`);
  if (fallback !== undefined) return fallback;
  throw new Error(`--${name} is required`);
}

function rootFlag(flags: Record<string, string | boolean>, name = 'root'): string {
  return path.resolve(stringFlag(flags, name, '.'));
}

export function usage(): string {
  return [
    'oauth2-conformance <command> [options]',
    '',
    'Commands:',
    '  run       --base-url URL --scenarios DIR [--requirements DIR] [--profile ID] [--report FILE] [--sut-config FILE]',
    '  validate  --scenarios DIR [--requirements DIR] [--profiles DIR]',
    '  validate-schemas  [--root DIR]   JSON Schema 2020-12 check of every data file',
    '  coverage  --scenarios DIR --requirements DIR [--profiles DIR] [--profile ID] [--min PERCENT] [--json]',
    '  status    [--root DIR] [--ports DIR] [--reports DIR] [--out FILE] [--check]   write (or --check) docs/STATUS.md',
    '  refresh-ports --from DIR [--root DIR]   refresh port snapshots and committed reports from local artifacts',
    '',
    'Exit codes: 0 success, 1 conformance/validation failure, 2 usage error.',
  ].join('\n');
}

async function commandValidate(flags: Record<string, string | boolean>): Promise<number> {
  const scenarioRoot = rootFlag(flags, 'scenarios');
  const scenarios = await loadScenarios(scenarioRoot);
  const requirements = flags.requirements !== undefined ? await loadRequirements(rootFlag(flags, 'requirements')) : [];
  const profiles = flags.profiles !== undefined ? await loadProfiles(rootFlag(flags, 'profiles')) : [];
  const coverage = buildCoverage(requirements, scenarios, profiles);
  console.log(`scenarios: ${scenarios.length}`);
  console.log(`requirements: ${requirements.length}`);
  console.log(`profiles: ${profiles.length}`);
  if (coverage.dangling.length > 0) {
    console.error(`dangling scenario requirements: ${coverage.dangling.join(', ')}`);
    return 1;
  }
  if (coverage.unknownProfiles.length > 0) {
    console.error(`unknown scenario profiles: ${coverage.unknownProfiles.join(', ')}`);
    return 1;
  }
  console.log('validate: OK');
  return 0;
}

async function commandValidateSchemas(flags: Record<string, string | boolean>): Promise<number> {
  const root = rootFlag(flags);
  const { checked, violations } = await validateRepository(root);
  for (const violation of violations) console.error(`INVALID ${violation.file} (${violation.kind}): ${violation.message}`);
  if (checked === 0) {
    console.error(`validate-schemas: no data files found under ${root}`);
    return 1;
  }
  if (violations.length > 0) return 1;
  console.log(`validate-schemas: OK (${checked} files)`);
  return 0;
}

async function commandCoverage(flags: Record<string, string | boolean>): Promise<number> {
  const scenarios = await loadScenarios(rootFlag(flags, 'scenarios'));
  const requirements = await loadRequirements(rootFlag(flags, 'requirements'));
  const profiles = flags.profiles !== undefined ? await loadProfiles(rootFlag(flags, 'profiles')) : [];
  const report = buildCoverage(requirements, scenarios, profiles, flags.profile !== undefined ? stringFlag(flags, 'profile') : undefined);
  if (flags.json === true) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(renderCoverage(report));
  }
  const min = flags.min !== undefined ? Number(stringFlag(flags, 'min')) : undefined;
  if (report.dangling.length > 0 || report.unknownProfiles.length > 0) return 1;
  if (min !== undefined && report.coveragePercent < min) {
    console.error(`coverage ${report.coveragePercent}% is below the required ${min}%`);
    return 1;
  }
  return 0;
}

async function filesIn(dir: string, pattern: RegExp): Promise<string[]> {
  try {
    return (await readdir(dir)).filter((name) => pattern.test(name)).sort().map((name) => path.join(dir, name));
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw cause;
  }
}

/** Recursively collect files matching a pattern (docs/reports/<impl>/<profile>.json). */
async function filesUnder(dir: string, pattern: RegExp): Promise<string[]> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw cause;
  }
  const found: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) found.push(...(await filesUnder(full, pattern)));
    else if (entry.isFile() && pattern.test(entry.name)) found.push(full);
  }
  return found.sort();
}

/** Render the data-derived status document; with --check, fail when the checked-in copy differs. */
async function commandStatus(flags: Record<string, string | boolean>): Promise<number> {
  const root = rootFlag(flags);
  const scenarios = await loadScenarios(path.join(root, 'scenarios'));
  const requirements = await loadRequirements(path.join(root, 'requirements'));
  const profiles = await loadProfiles(path.join(root, 'profiles'));
  const contract = computeContractStatus(scenarios, requirements, profiles);

  const portsDir = path.resolve(stringFlag(flags, 'ports', path.join(root, 'docs', 'ports')));
  const manifests: PortManifest[] = [];
  for (const file of await filesIn(portsDir, /\.ya?ml$/)) {
    try {
      manifests.push(parsePortManifest(await readFile(file, 'utf8')));
    } catch (cause) {
      throw new Error(`invalid port manifest ${file}: ${cause instanceof Error ? cause.message : String(cause)}`, { cause });
    }
  }
  const reports: PortReport[] = [];
  const reportsDir = path.resolve(stringFlag(flags, 'reports', path.join(root, 'docs', 'reports')));
  const reportFiles = await filesUnder(reportsDir, /\.json$/);
  if (reportFiles.length > 0) {
    for (const file of reportFiles) {
      const text = await readFile(file, 'utf8');
      let data: unknown;
      try {
        data = JSON.parse(text);
      } catch (cause) {
        console.error(`INVALID ${file}: unparseable: ${cause instanceof Error ? cause.message : String(cause)}`);
        return 1;
      }
      const violations = await validateReport(path.join(root, 'schemas'), data, path.relative(root, file));
      if (violations.length > 0) {
        for (const violation of violations) {
          console.error(`INVALID ${file} (${violation.kind}): ${violation.message}`);
        }
        return 1;
      }
      const record = data as PortReport;
      // The committed layout is <reportsDir>/<implementation>/<profile>.json. Bind
      // the report at that canonical depth so a mislabeled artifact (e.g. a Python
      // report committed under rust-oauth2-server/) cannot populate another port's
      // counts. Files at any other depth are not a recognized layout and fail with
      // a targeted error rather than a misleading implementation mismatch.
      const segments = path.relative(reportsDir, file).split(path.sep);
      if (segments.length !== 2 || segments[0] === '' || segments[1] === '') {
        console.error(
          `INVALID ${file}: expected reports layout <reports-dir>/<implementation>/<report>.json (got ${segments.length} directory component${segments.length === 1 ? '' : 's'})`,
        );
        return 1;
      }
      const reportedImpl = segments[0] as string;
      if (reportedImpl !== record.implementation) {
        console.error(
          `INVALID ${file}: declares implementation ${JSON.stringify(record.implementation)} but is filed under ${reportedImpl}`,
        );
        return 1;
      }
      // A non-wildcard report ran a single profile, so every result must carry that
      // profile; a disagreement means a corrupt (hand-edited) entry whose lone
      // failure would otherwise be silently dropped from the counts. Reject it
      // rather than attributing it to a profile it did not declare. `*` reports
      // legitimately carry per-result profiles (one run across many profiles).
      if (record.profile !== '*') {
        for (const result of record.results) {
          if (result.profile !== record.profile) {
            console.error(
              `INVALID ${file}: report profile is ${JSON.stringify(record.profile)} but a result declares profile ${JSON.stringify(result.profile)}`,
            );
            return 1;
          }
        }
      }
      reports.push(record);
    }
  }
  manifests.sort((a, b) => a.implementation.localeCompare(b.implementation));
  const markdown = renderStatus(
    contract,
    manifests.map((manifest) => computePortStatus(manifest, reports, requirements)),
  );

  const out = path.resolve(stringFlag(flags, 'out', path.join(root, 'docs', 'STATUS.md')));
  if (flags.check === true) {
    let current = '';
    try {
      current = await readFile(out, 'utf8');
    } catch (cause) {
      if ((cause as NodeJS.ErrnoException).code !== 'ENOENT') throw cause;
    }
    if (current !== markdown) {
      console.error(`status: ${path.relative(process.cwd(), out)} is stale. Regenerate it with \`pnpm conformance status --root ..\` (from runner/) and commit the result.`);
      return 1;
    }
    console.log(`status: ${path.relative(process.cwd(), out)} is up to date`);
    return 0;
  }
  await mkdir(path.dirname(out), { recursive: true });
  await writeFile(out, markdown, 'utf8');
  console.log(`status: wrote ${path.relative(process.cwd(), out)}`);
  return 0;
}

/** Refresh checked-in port snapshots/reports from a local artifact directory. */
async function commandRefreshPorts(flags: Record<string, string | boolean>): Promise<number> {
  const result = await refreshPorts({ from: stringFlag(flags, 'from'), root: rootFlag(flags, 'root') });
  console.log(`refreshed: ${result.updated.length > 0 ? result.updated.join(', ') : 'none'}`);
  for (const repo of result.missing) console.log(`missing: ${repo}`);
  return 0;
}

export async function commandRun(flags: Record<string, string | boolean>): Promise<number> {
  const baseUrl = stringFlag(flags, 'base-url');
  const scenarios = await loadScenarios(rootFlag(flags, 'scenarios'));
  const contractRef = parseContractRef(stringFlag(flags, 'contract', '0.1.0'));
  const sutConfigFile = flags['sut-config'] !== undefined ? path.resolve(stringFlag(flags, 'sut-config')) : undefined;
  const reportFile = flags.report !== undefined ? path.resolve(stringFlag(flags, 'report')) : undefined;
  const sut = sutConfigFile !== undefined
    ? await parseSutConfig(await readFile(sutConfigFile, 'utf8'), path.dirname(sutConfigFile))
    : undefined;
  const receiver = sut?.logoutReceiver !== undefined
    ? await startLogoutReceiver({
      host: new URL(sut.logoutReceiver.origin).hostname,
      port: Number(new URL(sut.logoutReceiver.origin).port || 80),
      ...(sut.logoutReceiver.path !== undefined ? { path: sut.logoutReceiver.path } : {}),
    })
    : undefined;
  if (receiver !== undefined && sut !== undefined) sut.logoutReceiverInstance = receiver;
  let mockIdp: MockIdp | undefined;
  try {
    if (sut?.mockIdp !== undefined) mockIdp = await startMockIdp({ origin: sut.mockIdp.origin });
  } catch (cause) {
    await receiver?.close();
    throw cause;
  }
  if (mockIdp !== undefined && sut !== undefined) sut.mockIdpInstance = mockIdp;
  let report: RunReport;
  try {
    report = await runScenarios(scenarios, {
      baseUrl,
      implementation: stringFlag(flags, 'implementation', 'system-under-test'),
      contract: contractRef.value,
      ...(flags.profile !== undefined ? { profile: stringFlag(flags, 'profile') } : {}),
      helpers: {
        'login-and-authorize': loginAndAuthorize,
        'logout': logout,
        'device-verify': deviceVerify,
        'dpop-proof': dpopProof,
        'client-assertion': clientAssertion,
        'forge-jwt': forgeJwt,
        'request-object': requestObject,
        'advance-clock': advanceClock,
        'dpop-nonce-mode': dpopNonceMode,
        'storage-fault': storageFault,
        'mock-idp-authorize': mockIdpAuthorize,
        'sut-restart': sutRestart,
        'request-on-instance': requestOnInstance,
        'mtls-request': mtlsRequest,
        'x5t-s256': x5tThumbprint,
        'step-up-protected-resource': stepUpProtectedResource,
        'rotate-signing-key': rotateSigningKey,
        'read-logout-token': readLogoutToken,
        'frontchannel-capture': frontchannelCapture,
        'prometheus-sample': prometheusSample,
        'verify-jws': verifyJws,
        'check-alg-jwks': checkAlgJwks,
        'sleep': sleep,
      },
      ...(sut !== undefined ? { sut } : {}),
    });
  } finally {
    await mockIdp?.close();
    await receiver?.close();
  }
  if (reportFile !== undefined) {
    await mkdir(path.dirname(reportFile), { recursive: true });
    await writeFile(reportFile, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  }
  for (const result of report.results) {
    const marker = result.outcome === 'pass' ? 'PASS' : result.outcome === 'deferred' ? 'DEFER' : 'FAIL';
    console.log(`${marker} ${result.id}${result.outcome === 'fail' ? ` (${result.diffs.length} diffs)` : ''}`);
    for (const diff of result.diffs) {
      console.log(`  - ${diff.path}: ${diff.reason} (expected ${JSON.stringify(diff.expected)}, actual ${JSON.stringify(diff.actual)})`);
    }
  }
  console.log(`contract=${contractRef.value} (${contractRef.kind}) executed=${report.executed} passed=${report.passed} failed=${report.failed} deferred=${report.deferred} verdict=${report.verdict}`);
  return report.verdict === 'pass' ? 0 : 1;
}

export async function main(argv: string[]): Promise<number> {
  const { command, flags } = parseArgs(argv);
  switch (command) {
    case 'run':
      return commandRun(flags);
    case 'validate':
      return commandValidate(flags);
    case 'validate-schemas':
      return commandValidateSchemas(flags);
    case 'coverage':
      return commandCoverage(flags);
    case 'status':
      return commandStatus(flags);
    case 'refresh-ports':
      return commandRefreshPorts(flags);
    case 'help':
    case '--help':
    case '-h':
      console.log(usage());
      return 0;
    default:
      console.error(usage());
      return 2;
  }
}

export async function readReport(file: string): Promise<RunReport> {
  return JSON.parse(await readFile(file, 'utf8')) as RunReport;
}

const invokedDirectly = process.argv[1] !== undefined && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (invokedDirectly) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      console.error(error instanceof Error ? error.message : String(error));
      process.exitCode = 2;
    },
  );
}
