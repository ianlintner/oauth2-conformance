/**
 * Coverage gate self-test.
 *
 * The core profile must never regress below its recorded stable-coverage
 * floor, and the `coverage` CLI must fail a run whose coverage is below a
 * requested minimum (the "no green-by-skip" acceptance gate: removing stable
 * scenarios must turn CI red, not silently lower the bar).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, mkdir, readFile, cp, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { loadRequirements, loadScenarios, loadProfiles } from '../src/loader.js';
import { buildCoverage, renderCoverage } from '../src/coverage.js';

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const runnerDir = path.join(repoRoot, 'runner');

function cli(args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/cli.ts', ...args], { cwd: runnerDir });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString()));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

const requirements = await loadRequirements(path.join(repoRoot, 'requirements'));
const scenarios = await loadScenarios(path.join(repoRoot, 'scenarios'));
const profiles = await loadProfiles(path.join(repoRoot, 'profiles'));
const report = buildCoverage(requirements, scenarios, profiles, 'core');
const hardeningReport = buildCoverage(requirements, scenarios, profiles, 'hardening');
const tokenLifecycleReport = buildCoverage(requirements, scenarios, profiles, 'token-lifecycle');
const oidcBasicReport = buildCoverage(requirements, scenarios, profiles, 'oidc-basic');
const extendedGrantsReport = buildCoverage(requirements, scenarios, profiles, 'extended-grants');

const native = (id: string) => {
  const s = scenarios.find((scenario) => scenario.id === id);
  assert.ok(s, `missing native scenario ${id}`);
  return s;
};

// The floor must match docs/core-coverage.md. Bump both together when part 3/3
// promotes draft scenarios to stable; never lower it to green a bad PR.
const CORE_STABLE_FLOOR = 44;

test('core profile covers its documented stable floor and has no dangling/unknown references', () => {
  assert.equal(report.unknownProfiles.length, 0, `unknown scenario profiles: ${report.unknownProfiles.join(', ')}`);
  assert.equal(report.dangling.length, 0, `dangling scenario requirements: ${report.dangling.join(', ')}`);
  assert.ok(
    report.coveredRequirements >= CORE_STABLE_FLOOR,
    `core coverage ${report.coveredRequirements}/${report.totalRequirements} dropped below floor ${CORE_STABLE_FLOOR}`,
  );
});

test('every core MUST-NOT and MUST requirement is covered, provisional, or documented', () => {
  // The documented non-coverage set is exactly the MAY / implementation-policy
  // requirements in docs/core-coverage.md; anything else at level MUST or
  // MUST NOT must have at least a stable or draft scenario.
  const documented = new Set([
    'RFC8252-8.12-as-may-block-embedded-user-agent',
    'RFC9700-2.6-http-upgrade-redirect-308',
    'RFC9700-2.6-https-enforcement-disableable',
    'RFC9700-4.13-forwarded-proto-trusted',
    'RFC9700-4.13-forwarded-proto-untrusted',
  ]);
  const uncovered = new Set(report.uncovered);
  const provisional = new Set(report.provisional);
  for (const req of requirements.filter((r) => r.profile === 'core')) {
    if (req.level !== 'MUST' && req.level !== 'MUST NOT') continue;
    const hasAny = !uncovered.has(req.id) || provisional.has(req.id) || documented.has(req.id);
    assert.ok(hasAny, `core ${req.level} requirement ${req.id} has no scenario and no documented reason`);
  }
});

test('every token-lifecycle MUST and MUST NOT requirement is covered, provisional, or documented', () => {
  // The documented set is the two owner-gated runtime gaps in
  // docs/token-lifecycle-coverage.md ("MUST / MUST NOT requirements with no
  // scenario"). Everything else at MUST / MUST NOT must have at least a
  // stable or draft scenario.
  const documented = new Set([
    'RFC7662-4-expiry-checked',
    'RFC9700-2.2.2-public-refresh-rotated-or-bound',
  ]);
  const uncovered = new Set(tokenLifecycleReport.uncovered);
  const provisional = new Set(tokenLifecycleReport.provisional);
  for (const req of requirements.filter((r) => r.profile === 'token-lifecycle')) {
    if (req.level !== 'MUST' && req.level !== 'MUST NOT') continue;
    const hasAny = !uncovered.has(req.id) || provisional.has(req.id) || documented.has(req.id);
    assert.ok(hasAny, `token-lifecycle ${req.level} requirement ${req.id} has no scenario and no documented reason`);
  }
});

test('token-lifecycle profile has no dangling/unknown references', () => {
  assert.equal(tokenLifecycleReport.unknownProfiles.length, 0, `unknown scenario profiles: ${tokenLifecycleReport.unknownProfiles.join(', ')}`);
  assert.equal(tokenLifecycleReport.dangling.length, 0, `dangling scenario requirements: ${tokenLifecycleReport.dangling.join(', ')}`);
});

// Contract v0.7 gap catalog (docs/capability-inventory.md): requirements added
// without scenarios. Scenarios land in later cards, then this pattern shrinks.
const CATALOGUED_NO_SCENARIO = /^(?:RPINIT-2-id-token-hint-signature-validated|BCL-2\.6-only-registered-clients-notified|RFC8725-|RFC7517-(?:4\.5-(?:kid-unique-across-rotation|new-tokens-use-new-kid|token-header-kid-present)|5-(?:old-key-published-during-grace|old-key-retired-after-grace|jwks-no-private-material|jwks-cache-headers))|RFC9207-3-|RFC9700-4\.4)/;

test('every oidc-basic MUST-NOT and MUST requirement is covered, provisional, or documented', () => {
  // Every MUST / MUST-NOT requirement in the oidc-basic profile has a
  // scenario; the draft set is the runner/SUT gaps catalogued in
  // docs/oidc-basic-coverage.md (numeric id_token claims, nonce echo,
  // prompt session control, foreign-aud logout hint, scope-claim set
  // exclusion). Part 3/3 runner extensions promote these to stable.
  const documented = new Set<string>([]);
  const uncovered = new Set(oidcBasicReport.uncovered);
  const provisional = new Set(oidcBasicReport.provisional);
  for (const req of requirements.filter((r) => r.profile === 'oidc-basic')) {
    if (req.level !== 'MUST' && req.level !== 'MUST NOT') continue;
    const hasAny = CATALOGUED_NO_SCENARIO.test(req.id) || !uncovered.has(req.id) || provisional.has(req.id) || documented.has(req.id);
    assert.ok(hasAny, `oidc-basic ${req.level} requirement ${req.id} has no scenario and no documented reason`);
  }
});

test('oidc-basic profile has no dangling/unknown references', () => {
  assert.equal(oidcBasicReport.unknownProfiles.length, 0, `unknown scenario profiles: ${oidcBasicReport.unknownProfiles.join(', ')}`);
  assert.equal(oidcBasicReport.dangling.length, 0, `dangling scenario requirements: ${oidcBasicReport.dangling.join(', ')}`);
});

test('extended-grants profile has no dangling/unknown references', () => {
  assert.equal(extendedGrantsReport.unknownProfiles.length, 0, `unknown scenario profiles: ${extendedGrantsReport.unknownProfiles.join(', ')}`);
  assert.equal(extendedGrantsReport.dangling.length, 0, `dangling scenario requirements: ${extendedGrantsReport.dangling.join(', ')}`);
  assert.ok(scenarios.some((s) => s.profile === 'extended-grants'), 'extended-grants has no scenarios');
  for (const req of requirements.filter((r) => r.profile === 'extended-grants')) {
    if (req.level !== 'MUST' && req.level !== 'MUST NOT') continue;
    const covered = !extendedGrantsReport.uncovered.includes(req.id);
    assert.ok(covered, `extended-grants ${req.level} requirement ${req.id} has no scenario; catalog it in docs/extended-grants-gaps.md`);
  }
});

test('hardening profile leaves no requirement without a scenario, including wrong-redirect-uri', () => {
  assert.equal(hardeningReport.unknownProfiles.length, 0, `unknown scenario profiles: ${hardeningReport.unknownProfiles.join(', ')}`);
  assert.deepEqual(hardeningReport.uncovered.filter((id) => !CATALOGUED_NO_SCENARIO.test(id)), [], `hardening requirements with no scenario: ${hardeningReport.uncovered.join(', ')}`);
  assert.equal(hardeningReport.dangling.length, 0, `dangling hardening scenario requirements: ${hardeningReport.dangling.join(', ')}`);
  const entry = hardeningReport.requirements.find((r) => r.requirement === 'RFC6749-4.1.3-wrong-redirect-uri');
  assert.ok(entry, 'RFC6749-4.1.3-wrong-redirect-uri must be a hardening requirement');
  assert.ok(entry.stable.length + entry.provisional.length > 0, 'RFC6749-4.1.3-wrong-redirect-uri must be referenced by a scenario');
});

test('the wrong-redirect-uri scenario genuinely expects an invalid_grant rejection after a real authorization', () => {
  const scenario = scenarios.find((s) => s.requirements.includes('RFC6749-4.1.3-wrong-redirect-uri'));
  assert.ok(scenario, 'a scenario must cite RFC6749-4.1.3-wrong-redirect-uri');
  assert.equal(scenario.profile, 'hardening');
  const text = JSON.stringify(scenario.steps);
  assert.match(text, /login-and-authorize/, 'the scenario must obtain a real authorization code, not use a placeholder');
  assert.match(text, /attacker\.example/, 'the exchange must present a redirect_uri different from the authorization request');
  assert.match(text, /invalid_grant/, 'the exchange must expect invalid_grant');
});

test('the loopback any-port positives prove a code is issued at the wildcard port, not just a login redirect', () => {
  // A bare 302 is satisfied by a login redirect; these positives must capture
  // an issued code at the wildcard port to prove it was actually matched.
  const expectedPrefix: Record<string, string> = {
    'core.native.loopback-ipv4-any-port': 'http://127.0.0.1:9999/cb?',
    'core.native.loopback-ipv6-any-port': 'http://[::1]:9999/cb?',
    'core.native.registered-loopback-any-port': 'http://127.0.0.1:7777/cb?',
  };
  for (const [id, prefix] of Object.entries(expectedPrefix)) {
    const scenario = native(id);
    assert.equal(scenario.status, 'stable');
    const text = JSON.stringify(scenario.steps);
    assert.match(text, /login-and-authorize/, `${id} must drive login-and-authorize to completion`);
    assert.match(text, /redirect\.query\.code/, `${id} must capture the issued authorization code`);
    assert.ok(text.includes(`"locationPrefix":${JSON.stringify(prefix)}`), `${id} must pin the redirect to ${prefix}`);
  }
});

test('the RFC 8252 7.3 / 8.3 localhost and family-distinct negatives really reject', () => {
  for (const id of ['core.native.loopback-path-exact', 'core.native.loopback-scheme-exact', 'core.native.loopback-families-distinct', 'core.native.localhost-no-wildcard']) {
    const scenario = native(id);
    assert.equal(scenario.status, 'stable');
    const text = JSON.stringify(scenario.steps);
    assert.match(text, /"status":400|status:400/, `${id} must expect a rejection`);
  }
});

test('coverage CLI fails below --min, proving the gate is not green-by-skip', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'cov-'));
  await mkdir(path.join(dir, 'scenarios'), { recursive: true });
  await writeFile(
    path.join(dir, 'scenarios', 'none.yaml'),
    'id: empty.none\nrequirements: [RFC6749-5.1-no-store]\nprofile: core\nstatus: draft\nsteps:\n  - id: token\n    request: { method: POST, path: /oauth/token, form: { grant_type: urn:bogus } }\n    expect: { status: 400 }\n',
  );
  const result = await cli(['coverage', '--scenarios', path.join(dir, 'scenarios'), '--requirements', path.join(repoRoot, 'requirements'), '--profiles', path.join(repoRoot, 'profiles'), '--profile', 'core', '--min', '100']);
  assert.notEqual(result.code, 0, 'coverage --min 100 with only a draft scenario must fail');
});

test('CI ratchet equals the recorded floor and a missing stable fixture turns it red (RED->GREEN)', async () => {
  const workflow = await readFile(path.join(repoRoot, '.github', 'workflows', 'runner.yml'), 'utf8');
  const match = /coverage .*--profile core --min ([0-9.]+)/.exec(workflow);
  assert.ok(match, 'runner.yml must gate core coverage with --min');
  const ciMin = Number(match[1]);
  const exactFloor = Math.round((CORE_STABLE_FLOOR / report.totalRequirements) * 1000) / 10;
  assert.equal(ciMin, exactFloor, `CI --min ${ciMin} must equal the truthful floor ${CORE_STABLE_FLOOR}/${report.totalRequirements} = ${exactFloor}% (no slack that lets a fixture vanish)`);
  assert.ok(report.coveragePercent >= ciMin, 'current coverage must satisfy the CI ratchet (GREEN)');

  const args = (dir: string) => ['coverage', '--scenarios', dir, '--requirements', path.join(repoRoot, 'requirements'), '--profiles', path.join(repoRoot, 'profiles'), '--profile', 'core', '--min', String(ciMin)];
  const green = await cli(args(path.join(repoRoot, 'scenarios')));
  assert.equal(green.code, 0, green.stdout + green.stderr);

  const copy = await mkdtemp(path.join(tmpdir(), 'cov-missing-'));
  await cp(path.join(repoRoot, 'scenarios'), copy, { recursive: true });
  await unlink(path.join(copy, 'core', 'native', 'loopback-ipv4-any-port.yaml'));
  const red = await cli(args(copy));
  assert.notEqual(red.code, 0, 'removing a stable fixture must fail the CI ratchet');
  assert.match(red.stderr, /below the required/);
});

// --must-only: numerator and denominator match STATUS.md's MUST/MUST NOT column.
const levels = ['MUST', 'MUST NOT', 'SHOULD', 'SHOULD NOT', 'MAY'] as const;
const syntheticRequirements = levels.map((level, index) => ({
  id: `R-${level.replace(' ', 'NOT-')}-${index}`, spec: 'X', clause: String(index + 1), level,
  profile: 'core', summary: `synthetic ${level} requirement`, link: 'https://example.org',
}));
const idAt = (index: number) => syntheticRequirements[index]!.id;
const [MUST, MUSTNOT, SHOULD, , MAY] = [idAt(0), idAt(1), idAt(2), idAt(3), idAt(4)] as const;
const syntheticScenario = (id: string, status: 'stable' | 'draft', reqs: string[]) => ({ id, title: id, requirements: reqs, profile: 'core', status, steps: [] });

test('mustOnly excludes non-MUST levels, keeps MUST/MUST NOT, and has no false dangling', () => {
  const scenarios = [syntheticScenario('stable.must', 'stable', [MUST]), syntheticScenario('draft.mustnot', 'draft', [MUSTNOT]), syntheticScenario('stable.should', 'stable', [SHOULD]), syntheticScenario('stable.may', 'stable', [MAY])];
  const all = buildCoverage(syntheticRequirements, scenarios);
  const must = buildCoverage(syntheticRequirements, scenarios, [], undefined, { mustOnly: true });
  assert.deepEqual([must.requirements.map((e) => e.requirement), must.totalRequirements, must.coveredRequirements, must.coveragePercent, must.mustOnly, must.dangling], [[MUST, MUSTNOT], 2, 1, 50, true, []]);
  assert.deepEqual(all.requirements.map((e) => e.requirement), syntheticRequirements.map((req) => req.id));
  assert.equal('mustOnly' in all, false, 'default report omits mustOnly');
});

test('mustOnly renderCoverage header differs; default header is unchanged', () => {
  const req = [syntheticRequirements[0]!];
  const scenarios = [syntheticScenario('stable.must', 'stable', [MUST])];
  assert.match(renderCoverage(buildCoverage(req, scenarios)), /^Requirement coverage: 1\/1 \(100%\)$/m);
  assert.match(renderCoverage(buildCoverage(req, scenarios, [], undefined, { mustOnly: true })), /^Requirement coverage \(MUST\/MUST NOT only\): 1\/1 \(100%\)$/m);
});

test('real contract --profile core --must-only matches the STATUS.md MUST denominator', async () => {
  const must = buildCoverage(requirements, scenarios, profiles, 'core', { mustOnly: true });
  assert.deepEqual([must.coveredRequirements, must.totalRequirements, must.coveragePercent, must.dangling.length], [41, 45, 91.1, 0]);
  // Citing real stable backers for each folded MUST prevents a doc-only claim.
  for (const [id, scenario] of [['RFC7636-4.1-code-challenge-required', 'core.pkce.missing-challenge'], ['RFC7636-4.3-verifier-mismatch', 'core.pkce.wrong-verifier'], ['RFC7636-4.6-s256-verify', 'core.token.code-exchange-succeeds']] as const) {
    assert.ok(must.requirements.find((e) => e.requirement === id)?.stable.includes(scenario), `${id} must be backed by stable ${scenario}`);
  }
  const result = await cli(['coverage', '--scenarios', path.join(repoRoot, 'scenarios'), '--requirements', path.join(repoRoot, 'requirements'), '--profiles', path.join(repoRoot, 'profiles'), '--profile', 'core', '--must-only', '--json']);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  const json = JSON.parse(result.stdout);
  assert.deepEqual([json.coveredRequirements, json.totalRequirements, json.coveragePercent, json.mustOnly], [41, 45, 91.1, true]);
});

async function writeSyntheticTree(dir: string, stableIds: string[]): Promise<void> {
  await mkdir(path.join(dir, 'requirements'), { recursive: true });
  await mkdir(path.join(dir, 'scenarios'), { recursive: true });
  const yaml = syntheticRequirements.map((req) => `- id: ${req.id}\n  spec: X\n  clause: "${req.clause}"\n  level: ${req.level}\n  profile: core\n  summary: ${req.summary}\n  link: ${req.link}\n`).join('');
  await writeFile(path.join(dir, 'requirements', 'synthetic.yaml'), yaml);
  for (const req of syntheticRequirements) await writeFile(path.join(dir, 'scenarios', `${req.id}.yaml`), `id: scenario.${req.id.toLowerCase()}\nrequirements: [${req.id}]\nprofile: core\nstatus: ${stableIds.includes(req.id) ? 'stable' : 'draft'}\nsteps: [{ id: token, request: { method: POST, path: /oauth/token }, expect: { status: 400 } }]\n`);
}

test('--must-only --min fails below 100% when a MUST is uncovered, passes when only non-MUSTs are', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'cov-must-'));
  const args = ['coverage', '--scenarios', path.join(dir, 'scenarios'), '--requirements', path.join(dir, 'requirements'), '--must-only', '--min', '100'];
  await writeSyntheticTree(dir, [MUST]);
  const red = await cli(args);
  assert.notEqual(red.code, 0, 'uncovered MUST must fail --must-only --min 100');
  assert.match(red.stderr, /below the required/);
  assert.match(red.stdout, /Requirement coverage \(MUST\/MUST NOT only\): 1\/2 \(50%\)/);
  await writeSyntheticTree(dir, [MUST, MUSTNOT]);
  const green = await cli(args);
  assert.equal(green.code, 0, green.stdout + green.stderr);
  assert.match(green.stdout, /Requirement coverage \(MUST\/MUST NOT only\): 2\/2 \(100%\)/);
});

test('default CLI behavior without --must-only is unchanged', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'cov-default-'));
  await writeSyntheticTree(dir, [MUST]);
  const base = ['coverage', '--scenarios', path.join(dir, 'scenarios'), '--requirements', path.join(dir, 'requirements')];
  const plain = await cli([...base, '--min', '0']);
  assert.equal(plain.code, 0, plain.stdout + plain.stderr);
  assert.match(plain.stdout, /^Requirement coverage: 1\/5 \(20%\)$/m);
  assert.doesNotMatch(plain.stdout, /MUST\/MUST NOT only/);
  const json = await cli([...base, '--json']);
  assert.equal(json.code, 0, json.stdout + json.stderr);
  assert.equal('mustOnly' in JSON.parse(json.stdout), false);
});
