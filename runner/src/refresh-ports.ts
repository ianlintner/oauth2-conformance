/**
 * Pure, local-only refresh of the checked-in port snapshots.
 *
 * Input layout (assembled by scripts/collect-port-reports.sh from `gh` output):
 *   <from>/<owner>/<repo>/conformance.yaml   port's claim manifest
 *   <from>/<owner>/<repo>/run.json           { head_sha, repository, run_id, run_url }
 *   <from>/<owner>/<repo>/reports/*.json     downloaded conformance reports
 *
 * Output (relative to --root):
 *   docs/ports/<implementation>.yaml         manifest + `# snapshot:` header
 *   docs/reports/<implementation>/*.json     committed reports (stale ones removed)
 *   docs/reports/<implementation>/SOURCE.md  provenance (run URL, head SHA)
 *
 * No network calls live here. Every report is schema-validated and bound to the
 * source manifest's `implementation` before any file is written, so a corrupt or
 * mislabeled artifact cannot silently become (or erase) a committed result.
 */

import { lstat, mkdir, readFile, readdir, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ABSENT_REDACTED } from './compare.js';
import { parsePortManifest, reportProfileConflict, type PortManifest, type PortReport } from './status-report.js';
import { validateReport } from './schema-validate.js';

export interface RefreshPortsOptions {
  from: string;
  root: string;
}

export interface RefreshPortsResult {
  /** Implementations whose downloaded reports were refreshed. */
  updated: string[];
  /** `owner/repo` inputs that had no conformance-report artifact (claims only). */
  missing: string[];
}

interface PortInput {
  repo: string;
  dir: string;
  manifest: PortManifest;
  manifestSource: string;
  headSha: string;
  repository: string;
  runId: number | null;
  runUrl: string | null;
}

const HEAD_SHA = /^[0-9a-f]{40}$/;
/** Mirrors schemas/implementation-manifest.schema.json `implementation` pattern. */
const IMPLEMENTATION_ID = /^[a-z][a-z0-9-]*$/;
/** `owner/repo`, matching the GitHub slug shape the collector emits. */
const REPOSITORY = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
/** A single-line http(s) URL with no control characters (breaks the TSV read otherwise). */
const CLEAN_URL = /^https?:\/\/[^\s\u0000-\u001f\u007f]+$/;

interface ReportContent {
  name: string;
  text: string;
}

/**
 * Reject (rather than commit) any result diff that failed a `$absent` matcher
 * but carries a non-redacted `actual` value. A `$absent` failure means a
 * secret/credential/private-key member was published; the redacted marker is
 * the only `actual` value it is ever safe to persist. An artifact produced by
 * an older runner that predates the redaction would carry the raw value here,
 * so ingestion must not copy it verbatim into docs/reports. Returns a
 * human-readable description of the first offending diff, or `undefined`.
 */
function unredactedAbsentDiff(report: PortReport): string | undefined {
  for (const result of report.results) {
    const diffs = (result as unknown as { diffs?: unknown }).diffs;
    if (!Array.isArray(diffs)) continue;
    for (const diff of diffs) {
      if (typeof diff !== 'object' || diff === null) continue;
      const entry = diff as Record<string, unknown>;
      if (entry.expected === '$absent' && entry.actual !== ABSENT_REDACTED) {
        return `result ${JSON.stringify(result.id)} has a failed $absent diff whose actual value is not redacted`;
      }
    }
  }
  return undefined;
}

async function dirsIn(dir: string): Promise<string[]> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw cause;
  }
  return entries.filter((entry) => entry.isDirectory()).map((entry) => entry.name).sort();
}

async function filesWithSuffix(dir: string, suffix: RegExp): Promise<string[]> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw cause;
  }
  return entries.filter((entry) => entry.isFile() && suffix.test(entry.name)).map((entry) => entry.name).sort();
}

/**
 * `readdir(..., { withFileTypes: true })` reports a symlink as neither `isFile()`
 * nor `isDirectory()`, so a symlinked report would be silently skipped — neither
 * ingested nor flagged as nested, and the stale-cleanup pass would also miss it.
 * `gh run download` produces plain files, so any symlink is unexpected input:
 * fail closed rather than follow it or drop it.
 */
async function rejectSymlink(dir: string, name: string): Promise<void> {
  const stats = await lstat(path.join(dir, name));
  if (stats.isSymbolicLink()) {
    throw new Error(`unexpected symlink in report input: ${path.join(dir, name)}`);
  }
}

/** Recursively collect files matching a suffix under `dir`, as absolute paths. */
async function filesUnder(dir: string, suffix: RegExp): Promise<string[]> {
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
    if (entry.isSymbolicLink()) {
      // A symlink is neither file nor directory under withFileTypes, so the
      // branches below would skip it entirely; flag it explicitly instead.
      await rejectSymlink(dir, entry.name);
    } else if (entry.isDirectory()) {
      found.push(...(await filesUnder(full, suffix)));
    } else if (entry.isFile() && suffix.test(entry.name)) {
      found.push(full);
    }
  }
  return found.sort();
}

/** Read one <repo> input directory, validating manifest identity and run.json. */
async function readInput(from: string, owner: string, name: string): Promise<PortInput> {
  const repo = `${owner}/${name}`;
  const dir = path.join(from, owner, name);
  const manifestText = await readFile(path.join(dir, 'conformance.yaml'), 'utf8');
  const manifest = parsePortManifest(manifestText);
  if (!IMPLEMENTATION_ID.test(manifest.implementation)) {
    throw new Error(`unsafe implementation name in ${repo}/conformance.yaml: ${manifest.implementation}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(await readFile(path.join(dir, 'run.json'), 'utf8'));
  } catch (cause) {
    throw new Error(`invalid JSON in ${path.join(dir, 'run.json')}: ${cause instanceof Error ? cause.message : String(cause)}`);
  }
  const run = (parsed ?? {}) as Record<string, unknown>;
  if (typeof run.head_sha !== 'string' || !HEAD_SHA.test(run.head_sha)) throw new Error(`${repo}/run.json needs a 40-char head_sha`);
  if (run.repository !== undefined && (typeof run.repository !== 'string' || !REPOSITORY.test(run.repository))) {
    throw new Error(`${repo}/run.json has an invalid repository: ${JSON.stringify(run.repository)}`);
  }
  if (run.run_url !== undefined && run.run_url !== null) {
    if (typeof run.run_url !== 'string' || !CLEAN_URL.test(run.run_url)) {
      throw new Error(`${repo}/run.json has an invalid run_url`);
    }
  }
  if (run.run_id !== undefined && run.run_id !== null && typeof run.run_id !== 'number') {
    throw new Error(`${repo}/run.json has an invalid run_id`);
  }
  const repository = typeof run.repository === 'string' && run.repository.length > 0 ? run.repository : repo;
  // run.json's `repository` must agree with the directory the input was placed
  // under (`<from>/<owner>/<name>`). Otherwise a caller could keep the directory
  // name constant while slipping a different source repository into the snapshot
  // provenance and the overwrite guard. The collector always emits them equal.
  if (repository !== repo) {
    throw new Error(
      `${repo}/run.json declares repository ${repository}, but the input directory is ${repo}; they must match`,
    );
  }
  const runId = typeof run.run_id === 'number' ? run.run_id : null;
  const runUrl = typeof run.run_url === 'string' && run.run_url.length > 0 ? run.run_url : null;

  return { repo, dir, manifest, manifestSource: manifestText, headSha: run.head_sha, repository, runId, runUrl };
}

/** Read and validate the incoming reports, binding each to the source manifest. */
async function readReports(root: string, input: PortInput): Promise<ReportContent[]> {
  const incoming = path.join(input.dir, 'reports');
  // List every `*.json` under `reports/` (recursively) so a partly nested
  // artifact — some reports at the top level and some in a subdirectory — is
  // detected instead of silently dropping the nested ones during stale cleanup.
  const allJson = await filesUnder(incoming, /\.json$/);
  const names = allJson
    .filter((file) => path.dirname(file) === incoming)
    .map((file) => path.relative(incoming, file))
    .sort();
  const nested = allJson.filter((file) => path.dirname(file) !== incoming);
  // A recorded run (`run_url` set) means the collector found a run with a
  // `conformance-report` artifact and downloaded it; if that produced no
  // top-level `*.json`, the layout is unrecognized (e.g. the artifact nested its
  // JSON in a subdirectory). Treating it as "missing" here would delete
  // committed measurements, so fail before any mutation instead. A claims-only
  // input has `run_url: null` and is the one case where "no reports" is the
  // expected, non-fatal outcome.
  if (names.length === 0 && (input.runUrl !== null || nested.length > 0)) {
    throw new Error(
      `unrecognized artifact layout in ${incoming} for ${input.repo}: a run was recorded but no top-level *.json reports found`,
    );
  }
  // A mix of top-level and nested reports (a partly nested artifact) would let
  // stale cleanup delete the nested measurements it did not see; reject it.
  if (nested.length > 0) {
    throw new Error(
      `unrecognized artifact layout in ${incoming} for ${input.repo}: nested report ${path.relative(input.dir, nested[0] as string)} is not a top-level *.json`,
    );
  }
  const contents: ReportContent[] = [];
  for (const name of names) {
    const file = path.join(incoming, name);
    const text = await readFile(file, 'utf8');
    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch (cause) {
      throw new Error(`invalid JSON in report ${file}: ${cause instanceof Error ? cause.message : String(cause)}`);
    }
    const violations = await validateReport(path.join(root, 'schemas'), data, path.relative(input.dir, file));
    if (violations.length > 0) throw new Error(`INVALID ${file}: ${violations.map((v) => v.message).join('; ')}`);
    const record = data as { implementation?: unknown };
    if (record.implementation !== input.manifest.implementation) {
      throw new Error(
        `report ${file} declares implementation ${JSON.stringify(record.implementation)}, ` +
          `but ${input.repo}/conformance.yaml declares ${input.manifest.implementation}`,
      );
    }
    // Apply the same per-result profile check `status` runs before aggregation, so
    // refresh cannot write a report STATUS will later refuse to read: a
    // non-wildcard report whose lone failing result carries a mistyped profile
    // would otherwise be silently dropped from the committed counts on re-read.
    const conflict = reportProfileConflict(data as PortReport);
    if (conflict !== undefined) throw new Error(`INVALID ${file}: ${conflict}`);
    // Reject an unredacted `$absent` failure before writing: a `$absent` diff
    // means a forbidden member (a secret) was present, and the only safe
    // `actual` value is the redaction marker. An older runner that predates
    // the redaction would emit the raw value here, which must not be committed.
    const absent = unredactedAbsentDiff(data as PortReport);
    if (absent !== undefined) throw new Error(`INVALID ${file}: ${absent}`);
    contents.push({ name, text: `${text.trimEnd()}\n` });
  }
  return contents;
}

/** Provenance note for one implementation's committed reports. */
function renderSource(input: PortInput, reportNames: string[]): string {
  const lines = [
    `# Report provenance for \`${input.manifest.implementation}\``,
    '',
    `Source repository: https://github.com/${input.repository}`,
  ];
  if (input.runUrl !== null) {
    lines.push(`Run: ${input.runUrl}`);
  } else {
    lines.push('Run: none');
  }
  lines.push(`Head SHA: \`${input.headSha}\``, '');
  if (input.runUrl === null) {
    lines.push(
      'No successful `main` push run with a `conformance-report` artifact was found at collection time. The manifest snapshot below is claims-only, refreshed from `conformance.yaml` on `main`.',
    );
  } else {
    lines.push('| Report file | Source run | Head SHA |');
    lines.push('|---|---|---|');
    for (const name of reportNames) lines.push(`| \`${name}\` | ${input.runUrl} | \`${input.headSha}\` |`);
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Refresh port snapshots from a local input directory. Pure: no network, no
 * implicit use of the caller's cwd beyond resolving the supplied paths.
 *
 * Every input repo is fully parsed and validated before any file is written,
 * so a mixed valid/invalid batch leaves the checkout untouched.
 */
export async function refreshPorts(options: RefreshPortsOptions): Promise<RefreshPortsResult> {
  const from = path.resolve(options.from);
  const root = path.resolve(options.root);
  const result: RefreshPortsResult = { updated: [], missing: [] };
  const inputRepos = new Set<string>();

  // Phase 1: read and validate every input, with no mutation.
  const inputs: Array<{ input: PortInput; reports: ReportContent[] }> = [];
  for (const owner of await dirsIn(from)) {
    for (const name of await dirsIn(path.join(from, owner))) {
      const repo = `${owner}/${name}`;
      inputRepos.add(repo);
      const input = await readInput(from, owner, name);
      const reports = await readReports(root, input);
      inputs.push({ input, reports });
    }
  }

  // Two inputs declaring the same `implementation` would both target
  // docs/reports/<impl>/, so phase 2's stale cleanup could erase one repo's
  // committed reports. Reject the collision before any file is written.
  const implOwner = new Map<string, string>();
  for (const { input } of inputs) {
    const impl = input.manifest.implementation;
    const prior = implOwner.get(impl);
    if (prior !== undefined) {
      throw new Error(
        `implementation '${impl}' is declared by both ${prior} and ${input.repo}; refusing to refresh (ambiguous docs/reports target)`,
      );
    }
    implOwner.set(impl, input.repo);
  }

  // A committed snapshot's `# snapshot: owner/repo@sha` header records who wrote
  // it. A partial refresh that supplies a different repository for the same
  // implementation must not overwrite (and delete) an existing snapshot from
  // another source; reject the owner mismatch before any mutation.
  const existingPortsDir = path.join(root, 'docs', 'ports');
  for (const { input } of inputs) {
    const impl = input.manifest.implementation;
    const existingPath = path.join(existingPortsDir, `${impl}.yaml`);
    let existingText: string;
    try {
      existingText = await readFile(existingPath, 'utf8');
    } catch (cause) {
      if ((cause as NodeJS.ErrnoException).code === 'ENOENT') continue;
      throw cause;
    }
    const existing = parsePortManifest(existingText);
    if (existing.snapshot !== undefined && existing.snapshot.source !== input.repo) {
      throw new Error(
        `existing snapshot for '${impl}' records source ${existing.snapshot.source}, but ${input.repo} claims it; refusing to overwrite`,
      );
    }
  }

  // Phase 2: write manifests, reports and provenance.
  for (const { input, reports } of inputs) {
    const impl = input.manifest.implementation;
    const keep = new Set(reports.map((entry) => entry.name));

    const manifestOut = path.join(root, 'docs', 'ports', `${impl}.yaml`);
    await mkdir(path.dirname(manifestOut), { recursive: true });
    const header = `# snapshot: ${input.repo}@${input.headSha}`;
    await writeFile(manifestOut, `${header}\n${input.manifestSource}`, 'utf8');

    const reportDir = path.join(root, 'docs', 'reports', impl);
    await mkdir(reportDir, { recursive: true });
    for (const old of await filesWithSuffix(reportDir, /\.json$/)) {
      if (!keep.has(old)) await unlink(path.join(reportDir, old));
    }
    for (const entry of reports) {
      await writeFile(path.join(reportDir, entry.name), entry.text, 'utf8');
    }
    await writeFile(
      path.join(reportDir, 'SOURCE.md'),
      renderSource(input, reports.map((entry) => entry.name).sort()),
      'utf8',
    );

    if (reports.length > 0) result.updated.push(impl);
    else result.missing.push(input.repo);
  }

  // A port's `implementation` can differ from its repository name (the TS
  // repo declares `ts-oauth2-server`). Drop the old, hand-copied filename when
  // the same source repo now writes a manifest under its real implementation.
  const portsDir = path.join(root, 'docs', 'ports');
  for (const name of await filesWithSuffix(portsDir, /\.ya?ml$/)) {
    const stem = name.replace(/\.ya?ml$/, '');
    const manifest = parsePortManifest(await readFile(path.join(portsDir, name), 'utf8'));
    if (manifest.implementation !== stem && manifest.snapshot !== undefined && inputRepos.has(manifest.snapshot.source)) {
      await unlink(path.join(portsDir, name));
    }
  }
  return result;
}
