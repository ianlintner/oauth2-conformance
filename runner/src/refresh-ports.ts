/**
 * Pure, local-only refresh of the checked-in port snapshots.
 *
 * Input layout (assembled by scripts/collect-port-reports.sh from `gh` output):
 *   <from>/<owner>/<repo>/conformance.yaml   port's claim manifest
 *   <from>/<owner>/<repo>/run.json           { head_sha, repository, ... }
 *   <from>/<owner>/<repo>/reports/*.json     downloaded conformance reports
 *
 * Output (relative to --root):
 *   docs/ports/<implementation>.yaml         manifest + `# snapshot:` header
 *   docs/reports/<implementation>/*.json     committed reports (stale ones removed)
 *
 * No network calls live here. Reports are schema-validated before being written,
 * so a corrupt artifact cannot silently become a committed result.
 */

import { mkdir, readFile, readdir, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { parsePortManifest, type PortManifest } from './status-report.js';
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
}

const HEAD_SHA = /^[0-9a-f]{40}$/;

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

/** Write the refreshed manifest/report files for one port, removing stale reports. */
async function refreshOne(
  root: string,
  input: PortInput,
): Promise<boolean> {
  const impl = input.manifest.implementation;
  if (!/^[A-Za-z0-9_.-]+$/.test(impl)) throw new Error(`unsafe implementation name: ${impl}`);

  const reportDir = path.join(root, 'docs', 'reports', impl);
  const incoming = path.join(input.dir, 'reports');
  const reportNames = await filesWithSuffix(incoming, /\.json$/);
  const keep = new Set<string>();
  const contents = new Map<string, string>();
  for (const name of reportNames) {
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
    keep.add(name);
    contents.set(name, `${text.trimEnd()}\n`);
  }

  // Validate before writing anything: a corrupt artifact leaves the checkout untouched.
  const manifestOut = path.join(root, 'docs', 'ports', `${impl}.yaml`);
  await mkdir(path.dirname(manifestOut), { recursive: true });
  const header = `# snapshot: ${input.repo}@${input.headSha}`;
  await writeFile(manifestOut, `${header}\n${input.manifestSource}`, 'utf8');

  await mkdir(reportDir, { recursive: true });
  for (const old of await filesWithSuffix(reportDir, /\.json$/)) {
    if (!keep.has(old)) await unlink(path.join(reportDir, old));
  }
  for (const [name, text] of contents) {
    await writeFile(path.join(reportDir, name), text, 'utf8');
  }
  return reportNames.length > 0;
}

/**
 * Refresh port snapshots from a local input directory. Pure: no network, no
 * implicit use of the caller's cwd beyond resolving the supplied paths.
 */
export async function refreshPorts(options: RefreshPortsOptions): Promise<RefreshPortsResult> {
  const from = path.resolve(options.from);
  const root = path.resolve(options.root);
  const result: RefreshPortsResult = { updated: [], missing: [] };
  const inputRepos = new Set<string>();

  for (const owner of await dirsIn(from)) {
    for (const name of await dirsIn(path.join(from, owner))) {
      const repo = `${owner}/${name}`;
      inputRepos.add(repo);
      const dir = path.join(from, owner, name);
      const manifestText = await readFile(path.join(dir, 'conformance.yaml'), 'utf8');
      const manifest = parsePortManifest(manifestText);
      let headSha: string;
      try {
        const run = JSON.parse(await readFile(path.join(dir, 'run.json'), 'utf8')) as { head_sha?: unknown };
        if (typeof run.head_sha !== 'string' || !HEAD_SHA.test(run.head_sha)) throw new Error('run.json needs a 40-char head_sha');
        headSha = run.head_sha;
      } catch (cause) {
        throw new Error(`invalid ${path.join(dir, 'run.json')}: ${cause instanceof Error ? cause.message : String(cause)}`);
      }
      const written = await refreshOne(root, { repo, dir, manifest, headSha, manifestSource: manifestText });
      if (written) result.updated.push(manifest.implementation);
      else result.missing.push(repo);
    }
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
