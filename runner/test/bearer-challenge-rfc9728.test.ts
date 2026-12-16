/**
 * Regression guards for RFC 9728 §5.1 compatibility on the four stable Bearer
 * 401 scenarios (`token-lifecycle.bearer.missing-token`,
 * `token-lifecycle.bearer.invalid-token`, `token-lifecycle.revocation.access-token`,
 * and `oidc-basic.userinfo.missing-token-401`).
 *
 * Each scenario must accept both legacy RFC 6750 challenges and RFC 9728
 * challenges carrying `resource_metadata="..."`, enforce RFC 9110 sender syntax
 * (no empty list elements, no BWS around `=`), validate RFC 6750 §3 absolute
 * web `error_uri` values, and reject missing headers, non-Bearer schemes,
 * unexpected error params on missing-token 401s, absent, wrong, or duplicate
 * `error` on invalid-token 401s, and duplicate `realm` parameters.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { compareResponse, type ActualResponse } from '../src/compare.js';
import { isAnyHeaderCheckSpec, isHeaderCheck } from '../src/matchers.js';
import { parseScenario, type Scenario, type ScenarioExpectation } from '../src/scenario.js';
import { checkDocument, loadValidators } from '../src/schema-validate.js';

const repository = path.resolve(import.meta.dirname, '../..');

async function loadScenario(relPath: string): Promise<Scenario> {
  return parseScenario(parseYaml(await readFile(path.join(repository, relPath), 'utf8')));
}

function stepExpectation(scenario: Scenario, stepId: string): ScenarioExpectation {
  const step = scenario.steps.find((s) => s.id === stepId);
  assert.ok(step?.expect, `${scenario.id} step ${stepId} must define expect`);
  return step.expect;
}

const MISSING_TOKEN_PASS = [
  'Bearer',
  'bearer resource_metadata="https://rs.example/.well-known/oauth-protected-resource"',
  'Bearer resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource"',
  'Bearer realm="example", resource_metadata="https://rs.example/.well-known/oauth-protected-resource"',
  'Bearer resource_metadata="https://rs.example/.well-known/oauth-protected-resource", scope="openid"',
  'Bearer realm="a, realm=b"',
  'Bearer realm="a\\"b", resource_metadata="https://rs.example/.well-known/oauth-protected-resource"',
  'Bearer realm="a, error=invalid_token"',
  'Bearer resource_metadata="https://rs.example/meta?a=1,error=x"',
  'Basic realm="legacy", Bearer resource_metadata="https://rs.example/.well-known/oauth-protected-resource"',
  'Negotiate YQ==, Bearer realm="a"',
  'Bearer realm="a", Negotiate YWI=',
  'Bearer realm="a", Negotiate YWI==',
  'Bearer, Basic realm="legacy"',
  'Bearer , Basic realm="legacy"',
  'Bearer\t, Basic realm="legacy"',
  'Bearer \t, Basic realm="legacy"',
  'Bearer realm="a", Bearer realm="b"',
  'Bearer resource_metadata="https://rs.example/.well-known/oauth-protected-resource", DPoP algs="ES256"',
];

const MISSING_TOKEN_FAIL: Array<{ label: string; headers: Record<string, string> }> = [
  { label: 'missing header', headers: {} },
  { label: 'empty header', headers: { 'www-authenticate': '' } },
  { label: 'only commas', headers: { 'www-authenticate': ', ,' } },
  { label: 'leading empty list element', headers: { 'www-authenticate': ', Bearer realm="a"' } },
  { label: 'trailing comma after bare Bearer', headers: { 'www-authenticate': 'Bearer ,' } },
  { label: 'trailing comma after Bearer param', headers: { 'www-authenticate': 'Bearer realm="a",' } },
  { label: 'empty auth-param list element', headers: { 'www-authenticate': 'Bearer , realm="example"' } },
  {
    label: 'repeated empty auth-param list elements',
    headers: { 'www-authenticate': 'Bearer ,, realm="example", resource_metadata="https://rs.example/.well-known/oauth-protected-resource"' },
  },
  { label: 'repeated commas between challenges', headers: { 'www-authenticate': 'Bearer realm="a",, Basic realm="legacy"' } },
  { label: 'HTAB and comma empty auth-param element', headers: { 'www-authenticate': 'Bearer \t, realm="example"' } },
  { label: 'HTAB between scheme and auth-param', headers: { 'www-authenticate': 'Bearer\trealm="a"' } },
  { label: 'SP plus HTAB between scheme and auth-param', headers: { 'www-authenticate': 'Bearer \trealm="a"' } },
  { label: 'HTAB and comma before Bearer auth-param', headers: { 'www-authenticate': 'Bearer\t, realm="example"' } },
  { label: 'BWS before = in auth-param', headers: { 'www-authenticate': 'Bearer realm ="api"' } },
  { label: 'BWS after = in auth-param', headers: { 'www-authenticate': 'Bearer realm= "api"' } },
  { label: 'BWS around = in auth-param', headers: { 'www-authenticate': 'Bearer realm = "api"' } },
  { label: 'BWS around = in sibling Basic auth-param', headers: { 'www-authenticate': 'Basic realm = "legacy", Bearer realm="api"' } },
  { label: 'unquoted realm param', headers: { 'www-authenticate': 'Bearer realm=api' } },
  { label: 'duplicate param on sibling Basic challenge', headers: { 'www-authenticate': 'Basic realm="a", REALM="b", Bearer realm="api"' } },
  { label: 'malformed token68 on Bearer', headers: { 'www-authenticate': 'Bearer foo' } },
  { label: 'bare padding token68 on Negotiate', headers: { 'www-authenticate': 'Negotiate ===, Bearer realm="a"' } },
  { label: 'empty auth-param value', headers: { 'www-authenticate': 'Bearer foo=' } },
  { label: 'empty resource_metadata value', headers: { 'www-authenticate': 'Bearer resource_metadata=""' } },
  { label: 'non-URL resource_metadata value', headers: { 'www-authenticate': 'Bearer resource_metadata=bogus' } },
  { label: 'opaque https resource_metadata URL without slashes', headers: { 'www-authenticate': 'Bearer resource_metadata="https:example.com"' } },
  { label: 'empty-authority https resource_metadata URL', headers: { 'www-authenticate': 'Bearer resource_metadata="https:///example.com"' } },
  { label: 'double-@ in resource_metadata authority', headers: { 'www-authenticate': 'Bearer resource_metadata="https://a@b@rs.example/meta"' } },
  { label: 'userinfo in https resource_metadata URL', headers: { 'www-authenticate': 'Bearer resource_metadata="https://user@rs.example/meta"' } },
  { label: 'non-RFC3986 pipe in resource_metadata URL', headers: { 'www-authenticate': 'Bearer resource_metadata="https://rs.example/a|b"' } },
  { label: 'resource_metadata URL with fragment', headers: { 'www-authenticate': 'Bearer resource_metadata="https://rs.example/meta#frag"' } },
  { label: 'resource_metadata URL with trailing hash', headers: { 'www-authenticate': 'Bearer resource_metadata="https://rs.example/meta#"' } },
  { label: 'whitespace-only scope value', headers: { 'www-authenticate': 'Bearer scope=" "' } },
  { label: 'double-spaced scope value', headers: { 'www-authenticate': 'Bearer scope="a  b"' } },
  { label: 'HTAB in scope value', headers: { 'www-authenticate': 'Bearer realm="a", scope="a\tb"' } },
  { label: 'unterminated quoted-string', headers: { 'www-authenticate': 'Bearer realm="unterminated' } },
  { label: 'control char in quoted-string', headers: { 'www-authenticate': 'Bearer realm="a\x07b"' } },
  { label: 'non-Bearer scheme Basic', headers: { 'www-authenticate': 'Basic realm="example"' } },
  { label: 'non-Bearer prefix BearerFoo', headers: { 'www-authenticate': 'BearerFoo' } },
  { label: 'error param on missing token', headers: { 'www-authenticate': 'Bearer error="invalid_token"' } },
  {
    label: 'resource_metadata plus error param on missing token',
    headers: { 'www-authenticate': 'Bearer resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource", error="invalid_token"' },
  },
  {
    label: 'case-insensitive ERROR param on missing token',
    headers: { 'www-authenticate': 'Bearer ERROR="invalid_token"' },
  },
  {
    label: 'error_description param on missing token',
    headers: { 'www-authenticate': 'Bearer error_description="Token expired"' },
  },
  {
    label: 'error_uri param on missing token',
    headers: { 'www-authenticate': 'Bearer error_uri="https://rs.example/errors"' },
  },
  { label: 'duplicate realm params', headers: { 'www-authenticate': 'Bearer realm="a", realm="b"' } },
  {
    label: 'duplicate resource_metadata params',
    headers: { 'www-authenticate': 'Bearer resource_metadata="https://rs.example/a", resource_metadata="https://rs.example/b"' },
  },
  { label: 'duplicate case-insensitive REALM params', headers: { 'www-authenticate': 'Bearer realm="a",REALM="b"' } },
  { label: 'duplicate realm across multiple Bearer challenges', headers: { 'www-authenticate': 'Bearer realm="a", Bearer realm="a"' } },
  { label: 'multiple Bearer challenges without distinct realms', headers: { 'www-authenticate': 'Bearer, Bearer realm="b"' } },
];

const INVALID_TOKEN_PASS = [
  'Bearer error="invalid_token"',
  'Bearer error=invalid_token',
  'BEARER Error="invalid_token", Resource_Metadata="https://rs.example/.well-known/oauth-protected-resource"',
  'Bearer error="invalid_token", error_uri="https://rs.example/errors/invalid-token"',
  'Bearer error="invalid_token", error_uri="https://rs.example/errors#invalid_token"',
  'Bearer error="invalid_token", error_uri="http://localhost:8080/docs/err?code=1"',
  'Bearer error="invalid_token", resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource"',
  'Bearer resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource", error="invalid_token"',
  'Bearer realm="example", error="invalid_token", resource_metadata="https://rs.example/.well-known/oauth-protected-resource"',
  'Bearer error="invalid_token", error_description="Token expired", resource_metadata="https://rs.example/.well-known/oauth-protected-resource"',
  'Bearer realm="a, realm=b", error="invalid_token"',
  'Bearer realm="a", error="invalid_token", Bearer realm="b", error="invalid_token"',
  'Negotiate YQ==, Bearer error="invalid_token"',
  'Negotiate YQ=, Bearer error="invalid_token"',
  'Bearer error=invalid_token, Negotiate YWI=',
  'Bearer error="invalid_token", DPoP algs="ES256"',
];

const INVALID_TOKEN_FAIL: Array<{ label: string; headers: Record<string, string> }> = [
  { label: 'missing header', headers: {} },
  { label: 'bare Bearer without error', headers: { 'www-authenticate': 'Bearer' } },
  { label: 'empty list element before error param', headers: { 'www-authenticate': 'Bearer ,, error=invalid_token' } },
  { label: 'BWS around = in error param', headers: { 'www-authenticate': 'Bearer error = "invalid_token"' } },
  { label: 'HTAB between scheme and error param', headers: { 'www-authenticate': 'Bearer\terror="invalid_token"' } },
  {
    label: 'resource_metadata without error',
    headers: { 'www-authenticate': 'Bearer resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource"' },
  },
  { label: 'wrong error code', headers: { 'www-authenticate': 'Bearer error="insufficient_scope"' } },
  { label: 'wrong error code case', headers: { 'www-authenticate': 'Bearer error="INVALID_TOKEN"' } },
  { label: 'unquoted wrong error code case', headers: { 'www-authenticate': 'Bearer error=INVALID_TOKEN' } },
  { label: 'relative path error_uri (/help)', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="/help"' } },
  { label: 'relative path error_uri (../doc)', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="../doc"' } },
  { label: 'relative path error_uri (errors/invalid-token#detail)', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="errors/invalid-token#detail"' } },
  { label: 'query-only error_uri (?q)', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="?q"' } },
  { label: 'fragment-only error_uri (#why)', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="#why"' } },
  { label: 'network-path error_uri (//user@rs.example/help)', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="//user@rs.example/help"' } },
  { label: 'mailto scheme error_uri', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="mailto:ops@rs.example"' } },
  { label: 'javascript scheme error_uri', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="javascript:alert(1)"' } },
  { label: 'malformed error_uri percent encoding', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="https://rs.example/%GG"' } },
  { label: 'non-RFC3986 pipe in error_uri', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="https://rs.example/a|b"' } },
  { label: 'multiple fragments in error_uri', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="https://rs.example/err#bar#baz"' } },
  { label: 'invalid scheme/colon error_uri', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="1a:bar"' } },
  { label: 'opaque https error_uri without slashes', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="https:example.com"' } },
  { label: 'empty-authority https error_uri', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="https:///example.com"' } },
  { label: 'double-@ in https error_uri', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="https://a@b@rs.example/err"' } },
  { label: 'userinfo in https error_uri', headers: { 'www-authenticate': 'Bearer error=invalid_token, error_uri="https://user@rs.example/err"' } },
  { label: 'HTAB in error_description', headers: { 'www-authenticate': 'Bearer error="invalid_token", error_description="a\tb"' } },
  { label: 'error prefix mismatch', headers: { 'www-authenticate': 'Bearer noterror="invalid_token"' } },
  { label: 'error suffix mismatch', headers: { 'www-authenticate': 'Bearer error="invalid_token_extra"' } },
  { label: 'non-Bearer scheme', headers: { 'www-authenticate': 'Basic error="invalid_token"' } },
  { label: 'bare padding token68 on Negotiate', headers: { 'www-authenticate': 'Negotiate ===, Bearer error="invalid_token"' } },
  {
    label: 'error belongs to another challenge',
    headers: { 'www-authenticate': 'Bearer realm="api", Basic error="invalid_token"' },
  },
  {
    label: 'duplicate contradictory error params',
    headers: { 'www-authenticate': 'Bearer error="insufficient_scope", ERROR="invalid_token"' },
  },
  {
    label: 'duplicate realm params',
    headers: { 'www-authenticate': 'Bearer realm="a", realm="b", error="invalid_token"' },
  },
  {
    label: 'multiple Bearer challenges where first has wrong error',
    headers: { 'www-authenticate': 'Bearer realm="a", error="insufficient_scope", Bearer realm="b", error="invalid_token"' },
  },
  {
    label: 'multiple Bearer challenges where second misses error',
    headers: { 'www-authenticate': 'Bearer realm="a", error="invalid_token", Bearer realm="b"' },
  },
];

test('missing-token Bearer 401 scenarios accept legacy and RFC 9728 challenges and reject invalid ones', async () => {
  for (const rel of [
    'scenarios/token-lifecycle/bearer/missing-token.yaml',
    'scenarios/oidc-basic/userinfo/missing-token-401.yaml',
  ]) {
    const scenario = await loadScenario(rel);
    assert.equal(scenario.status, 'stable');
    const expect = stepExpectation(scenario, 'userinfo');

    for (const header of MISSING_TOKEN_PASS) {
      const actual: ActualResponse = { status: 401, headers: { 'www-authenticate': header }, body: undefined };
      assert.deepEqual(compareResponse(expect, actual), [], `${scenario.id} should accept ${header}`);
    }
    for (const { label, headers } of MISSING_TOKEN_FAIL) {
      const actual: ActualResponse = { status: 401, headers, body: undefined };
      assert.ok(
        compareResponse(expect, actual).length > 0,
        `${scenario.id} must reject ${label}`,
      );
    }
    // Negative status control
    assert.ok(
      compareResponse(expect, {
        status: 403,
        headers: { 'www-authenticate': 'Bearer resource_metadata="https://rs.example/.well-known/oauth-protected-resource"' },
        body: undefined,
      }).length > 0,
      `${scenario.id} must still reject wrong status`,
    );
  }
});

test('strict bearerChallenge without allowBare rejects parameterless Bearer and malformed lists per RFC 6750 §3 & RFC 9110 §5.6.1.1', () => {
  const strictExpect: ScenarioExpectation = {
    status: 401,
    headers: {
      'www-authenticate': { $headerCheck: { check: 'bearerChallenge', forbidError: true } },
    },
  };
  for (const header of [
    'Bearer',
    'Bearer ,',
    'Bearer, Basic realm="legacy"',
    'Bearer , Basic realm="legacy"',
    'Bearer \t, Basic realm="legacy"',
    'Bearer \t, realm="example"',
    'Bearer realm = "example"',
  ]) {
    const actual: ActualResponse = { status: 401, headers: { 'www-authenticate': header }, body: undefined };
    assert.ok(compareResponse(strictExpect, actual).length > 0, `strict check must reject ${header}`);
  }
  for (const header of [
    'Bearer realm="example"',
    'Bearer resource_metadata="https://rs.example/.well-known/oauth-protected-resource"',
  ]) {
    const actual: ActualResponse = { status: 401, headers: { 'www-authenticate': header }, body: undefined };
    assert.deepEqual(compareResponse(strictExpect, actual), [], `strict check must accept ${header}`);
  }
});

test('invalid-token and revocation Bearer 401 scenarios accept legacy and RFC 9728 challenges and reject invalid ones', async () => {
  for (const rel of [
    'scenarios/token-lifecycle/bearer/invalid-token.yaml',
    'scenarios/token-lifecycle/revocation/access-token.yaml',
  ]) {
    const scenario = await loadScenario(rel);
    assert.equal(scenario.status, 'stable');
    const expect = stepExpectation(scenario, 'userinfo');
    const body = rel.includes('invalid-token') ? { error: 'invalid_token' } : undefined;

    for (const header of INVALID_TOKEN_PASS) {
      const actual: ActualResponse = { status: 401, headers: { 'www-authenticate': header }, body };
      assert.deepEqual(compareResponse(expect, actual), [], `${scenario.id} should accept ${header}`);
    }
    for (const { label, headers } of INVALID_TOKEN_FAIL) {
      const actual: ActualResponse = { status: 401, headers, body };
      assert.ok(
        compareResponse(expect, actual).length > 0,
        `${scenario.id} must reject ${label}`,
      );
    }
    // Negative status control
    assert.ok(
      compareResponse(expect, {
        status: 200,
        headers: { 'www-authenticate': 'Bearer error="invalid_token"' },
        body,
      }).length > 0,
      `${scenario.id} must reject non-401 status`,
    );
    // Negative body control where body.error is asserted
    if (rel.includes('invalid-token')) {
      assert.ok(
        compareResponse(expect, {
          status: 401,
          headers: { 'www-authenticate': 'Bearer error="invalid_token"' },
          body: { error: 'access_denied' },
        }).length > 0,
        `${scenario.id} must reject mismatched body.error`,
      );
    }
  }
});

test('$anyHeader dispatches bearerChallenge checks at runtime', () => {
  const anyMissingExpect: ScenarioExpectation = {
    status: 401,
    headers: {
      $anyHeader: {
        checks: [{ header: 'www-authenticate', check: 'bearerChallenge', forbidError: true, allowBare: true }],
      },
    },
  };
  assert.deepEqual(
    compareResponse(anyMissingExpect, {
      status: 401,
      headers: { 'www-authenticate': 'Bearer resource_metadata="https://rs.example/.well-known/oauth-protected-resource"' },
      body: undefined,
    }),
    [],
  );
  assert.ok(
    compareResponse(anyMissingExpect, {
      status: 401,
      headers: { 'www-authenticate': 'Bearer error="invalid_token"' },
      body: undefined,
    }).length > 0,
  );

  const anyInvalidExpect: ScenarioExpectation = {
    status: 401,
    headers: {
      $anyHeader: {
        checks: [{ header: 'www-authenticate', check: 'bearerChallenge', error: 'invalid_token' }],
      },
    },
  };
  assert.deepEqual(
    compareResponse(anyInvalidExpect, {
      status: 401,
      headers: { 'www-authenticate': 'Bearer error="invalid_token", resource_metadata="https://rs.example/.well-known/oauth-protected-resource"' },
      body: undefined,
    }),
    [],
  );
  assert.ok(
    compareResponse(anyInvalidExpect, {
      status: 401,
      headers: { 'www-authenticate': 'Bearer realm="api"' },
      body: undefined,
    }).length > 0,
  );
});

test('parseAuthChallenges trims long internal whitespace runs in linear time', () => {
  const expect: ScenarioExpectation = {
    status: 401,
    headers: {
      'www-authenticate': { $headerCheck: { check: 'bearerChallenge', forbidError: true } },
    },
  };
  const header = `Bearer realm="${' '.repeat(15000)}"`;
  const start = performance.now();
  const diffs = compareResponse(expect, {
    status: 401,
    headers: { 'www-authenticate': header },
    body: undefined,
  });
  const elapsedMs = performance.now() - start;
  assert.deepEqual(diffs, []);
  assert.ok(elapsedMs < 50, `expected linear-time parse (< 50 ms), got ${elapsedMs.toFixed(2)} ms`);
});

test('schema, scenario parser, and matcher validators agree on $headerCheck and $anyHeader shapes', async () => {
  const validators = await loadValidators(path.join(repository, 'schemas'));
  const makeScenarioDoc = (headers: Record<string, unknown>) => ({
    id: 'test.bearer-schema-parity',
    requirements: ['RFC6750-3-missing-token-challenge'],
    profile: 'token-lifecycle',
    status: 'stable',
    steps: [
      {
        id: 'step1',
        request: { method: 'GET', path: '/userinfo' },
        expect: { status: 401, headers },
      },
    ],
  });

  const validHeaderDocs: Array<Record<string, unknown>> = [
    { 'www-authenticate': { $headerCheck: { check: 'bearerChallenge', forbidError: true } } },
    { 'www-authenticate': { $headerCheck: { check: 'bearerChallenge', forbidError: true, allowBare: true } } },
    { 'www-authenticate': { $headerCheck: { check: 'bearerChallenge', error: 'invalid_token' } } },
    { $anyHeader: { checks: [{ header: 'www-authenticate', check: 'bearerChallenge', forbidError: true, allowBare: true }] } },
    { $anyHeader: { checks: [{ header: 'content-security-policy', check: 'noThirdPartyFetch' }] } },
  ];
  for (const headers of validHeaderDocs) {
    const doc = makeScenarioDoc(headers);
    assert.deepEqual(checkDocument(validators, 'scenario', doc), []);
    assert.doesNotThrow(() => parseScenario(doc));
  }

  const invalidDirectChecks: Array<{ label: string; check: Record<string, unknown> }> = [
    { label: 'bearerChallenge with values', check: { check: 'bearerChallenge', values: ['a'] } },
    { label: 'bearerChallenge with unknown key', check: { check: 'bearerChallenge', extra: true } },
    { label: 'bearerChallenge with non-boolean allowBare', check: { check: 'bearerChallenge', forbidError: true, allowBare: 'yes' } },
    { label: 'bearerChallenge with both forbidError and error', check: { check: 'bearerChallenge', forbidError: true, error: 'invalid_token' } },
    { label: 'noThirdPartyFetch with values', check: { check: 'noThirdPartyFetch', values: ['self'] } },
    { label: 'oneOf with forbidError', check: { check: 'oneOf', values: ['DENY'], forbidError: true } },
  ];
  for (const { label, check } of invalidDirectChecks) {
    const headers = { 'www-authenticate': { $headerCheck: check } };
    const doc = makeScenarioDoc(headers);
    assert.ok(checkDocument(validators, 'scenario', doc).length > 0, `schema must reject direct ${label}`);
    assert.throws(() => parseScenario(doc), TypeError, `parseScenario must reject direct ${label}`);
    assert.equal(isHeaderCheck(headers['www-authenticate']), false, `isHeaderCheck must reject direct ${label}`);

    const anySpec = { checks: [{ header: 'www-authenticate', ...check }] };
    const anyDoc = makeScenarioDoc({ $anyHeader: anySpec });
    assert.ok(checkDocument(validators, 'scenario', anyDoc).length > 0, `schema must reject $anyHeader ${label}`);
    assert.throws(() => parseScenario(anyDoc), TypeError, `parseScenario must reject $anyHeader ${label}`);
    assert.equal(isAnyHeaderCheckSpec(anySpec), false, `isAnyHeaderCheckSpec must reject $anyHeader ${label}`);
  }

  const invalidAnyHeaderShapes: Array<{ label: string; value: unknown }> = [
    { label: '$nonempty matcher under $anyHeader', value: { $nonempty: true } },
    { label: '$regex matcher under $anyHeader', value: { $regex: 'foo' } },
    {
      label: 'nested $anyHeader wrapper',
      value: { $anyHeader: { checks: [{ header: 'www-authenticate', check: 'bearerChallenge', forbidError: true }] } },
    },
    { label: 'string literal under $anyHeader', value: 'Bearer' },
  ];
  for (const { label, value } of invalidAnyHeaderShapes) {
    const anyDoc = makeScenarioDoc({ $anyHeader: value });
    assert.ok(checkDocument(validators, 'scenario', anyDoc).length > 0, `schema must reject ${label}`);
    assert.throws(() => parseScenario(anyDoc), TypeError, `parseScenario must reject ${label}`);
    assert.equal(isAnyHeaderCheckSpec(value), false, `isAnyHeaderCheckSpec must reject ${label}`);
  }
});
