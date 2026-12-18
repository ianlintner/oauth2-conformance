/**
 * Regression tests for the independent review of PR #57 (docs-only findings):
 *  - README must not say the whole `hardening` profile is draft. After the
 *    hardening coverage slice (main #56), STATUS.md reports 6 stable, 4
 *    reference-deviation and 3 draft hardening scenarios; PKCE requirements
 *    are folded into core after the C-V1-PROMOTE-A slice.
 *  - docs/standards-map.md must not reintroduce the "listed rather than
 *    added now" sentence. The "Former coverage holes (now mapped)" section
 *    now maps each hole to a HARD-HOLE-* requirement, so that sentence is
 *    false even though a merge of main briefly brought it back.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const runnerDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(runnerDir, '..');

function readDoc(relative: string): string {
  return fs.readFileSync(path.join(repoRoot, relative), 'utf8');
}

test('README does not claim the whole hardening profile is draft', () => {
  const readme = readDoc('README.md');
  assert.doesNotMatch(readme, /The `pkce` and `hardening` profiles[^\n]*still `draft`/);
  assert.match(readme, /Some `hardening` scenarios[^\n]*PKCE requirements are folded into `core`/);
  assert.doesNotMatch(readme, /The `pkce` profile/);
});

test('standards-map does not reintroduce the stale "listed rather than added" sentence', () => {
  const map = readDoc(path.join('docs', 'standards-map.md'));
  assert.doesNotMatch(map, /listed rather than added now/i);
  assert.match(map, /## Former coverage holes \(now mapped\)/);
});
