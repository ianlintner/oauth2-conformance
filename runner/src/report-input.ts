/** Shared publication boundary for status, refresh-ports and standalone reload. */
import { lstat, readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ABSENT_REDACTED, observedKeyTypes, type Diff } from './compare.js';
import type { RunReport } from './runner.js';
import { validateReport } from './schema-validate.js';
import { reportProfileConflict, type PortReportResult } from './status-report.js';

// The schema permits reports with only these required fields. Don't fabricate
// timestamps, verdicts or other optional runner metadata for older producers.
type Snapshot = Pick<RunReport, 'implementation' | 'contract' | 'profile' | 'executed' | 'passed' | 'failed' | 'deferred'> & {
  verdict?: RunReport['verdict'];
  results: (PortReportResult & { diffs?: Diff[] })[];
};

/** Never forward a producer's free-form diff, including its path and reason. */
function publicDiff(file: string, diff: Partial<Diff>): Diff {
  const path = '<redacted>';
  if (diff.expected === '$absent') {
    if (diff.actual !== ABSENT_REDACTED) throw new Error(`INVALID ${file}: failed $absent diff whose actual value is not redacted`);
    return { path, expected: '$absent', actual: ABSENT_REDACTED, reason: 'unexpected field present' };
  }
  if (diff.expected === '$hasKeyType' || (typeof diff.expected === 'string' && diff.expected.startsWith('<JWK with kty '))) {
    // Legacy reports embedded whole keys; new ones carry only type names.
    const keys = Array.isArray(diff.actual) ? diff.actual : [];
    const actual = observedKeyTypes(keys.map((key: unknown) => typeof key === 'string' ? { kty: key } : key));
    return { path, expected: '$hasKeyType', actual, reason: 'JWK type mismatch' };
  }
  return { path, expected: '<redacted>', actual: '<redacted>', reason: 'diagnostic redacted' };
}

export async function readReport(file: string, schemaDir = fileURLToPath(new URL('../../schemas/', import.meta.url))): Promise<Snapshot> {
  const text = await readFile(file, 'utf8');
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    // SyntaxError.message can quote a fragment of the original artifact.
    throw new Error(`INVALID ${file}: invalid JSON in report`);
  }
  const violations = await validateReport(schemaDir, data, file);
  if (violations.length > 0) throw new Error(`INVALID ${file}: ${violations.map((v) => v.message).join('; ')}`);
  const report = data as Snapshot;
  const conflict = reportProfileConflict(report);
  if (conflict !== undefined) throw new Error(`INVALID ${file}: ${conflict}`);

  // Rebuild, don't spread or copy the original bytes. In particular, title,
  // note, error and arbitrary additional diff members are not evidence fields.
  const { implementation, contract, profile, executed, passed, failed, deferred, verdict } = report;
  return {
    implementation, contract, profile, executed, passed, failed, deferred,
    ...(verdict === undefined ? {} : { verdict }),
    results: report.results.map(({ id, profile, status, outcome, diffs }) => ({
      id, profile, status, outcome,
      ...(diffs === undefined ? {} : { diffs: diffs.map((diff) => publicDiff(file, diff)) }),
    })),
  };
}

/** Reject symlinks at the input root and below it, including non-JSON entries. */
export async function reportFilesUnder(dir: string): Promise<string[]> {
  let entries;
  try {
    if ((await lstat(dir)).isSymbolicLink()) throw new Error(`unexpected symlink in report input: ${dir}`);
    entries = await readdir(dir, { withFileTypes: true });
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw cause;
  }
  const found: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) throw new Error(`unexpected symlink in report input: ${full}`);
    if (entry.isDirectory()) found.push(...(await reportFilesUnder(full)));
    else if (entry.isFile() && entry.name.endsWith('.json')) found.push(full);
  }
  return found.sort();
}
