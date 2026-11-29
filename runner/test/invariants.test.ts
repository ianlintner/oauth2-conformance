/**
 * Invariant catalog self-test.
 *
 * Every named invariant in invariants/*.yaml must parse, cite an existing
 * core requirement, and use a well-formed INV- id. Scenarios reference
 * invariants only in prose (note text); the machine wiring arrives in
 * part 3/3, so this test guards the catalog's own consistency today.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { loadRequirements } from '../src/loader.js';

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const requirements = await loadRequirements(path.join(repoRoot, 'requirements'));
const requirementIds = new Set(requirements.map((r) => r.id));
const profileFiles = await readdir(path.join(repoRoot, 'profiles'));
const validProfiles = new Set(
  profileFiles.filter((f) => /\.ya?ml$/.test(f)).map((f) => f.replace(/\.ya?ml$/, '')),
);

interface Invariant {
  id: string;
  profile: string;
  summary: string;
  requirement: string;
}

const entries = await readdir(path.join(repoRoot, 'invariants'));
const invariants: Invariant[] = [];
for (const file of entries) {
  if (!/\.ya?ml$/.test(file)) continue;
  const docs = parseYaml(await readFile(path.join(repoRoot, 'invariants', file), 'utf8')) as Invariant[];
  invariants.push(...(Array.isArray(docs) ? docs : [docs]));
}

test('invariant catalog is nonempty and well-formed', () => {
  assert.ok(invariants.length > 0, 'invariants/ must contain at least one invariant');
  for (const inv of invariants) {
    assert.match(inv.id, /^INV-[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$/, `bad invariant id ${inv.id}`);
    assert.ok(validProfiles.has(inv.profile), `unknown invariant profile ${inv.profile}`);
    assert.ok(requirementIds.has(inv.requirement), `invariant ${inv.id} cites unknown requirement ${inv.requirement}`);
  }
});

test('invariant ids are unique', () => {
  const ids = new Set(invariants.map((i) => i.id));
  assert.equal(ids.size, invariants.length, 'duplicate invariant ids');
});

test('every resource-profile invariant is cited by a resource scenario and every cited INV-RES id exists', async () => {
  const { loadScenarios } = await import('../src/loader.js');
  const scenarios = await loadScenarios(path.join(repoRoot, 'scenarios', 'resource'));
  const cited = new Set<string>();
  for (const scenario of scenarios) {
    for (const match of (scenario.note ?? '').matchAll(/INV-RES-[A-Z0-9-]+[A-Z0-9]/g)) cited.add(match[0]);
  }
  const defined = new Set(invariants.filter((i) => i.profile === 'resource').map((i) => i.id));
  for (const id of cited) assert.ok(defined.has(id), `scenario cites undefined invariant ${id}`);
  for (const id of defined) assert.ok(cited.has(id), `invariant ${id} is not cited by any resource scenario`);
});
