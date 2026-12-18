# Core profile coverage register

This file records, per core-profile requirement, whether it has a stable
scenario, a draft scenario awaiting a runner/SUT feature, a reference-deviation
scenario, or a documented non-coverage reason. Regenerate the coverage table
with:

    cd runner && pnpm conformance coverage --scenarios ../scenarios \
      --requirements ../requirements --profiles ../profiles --profile core --min 0

Scenario statuses used by the core profile:

- `stable`: fixture complete and passing against the pinned Rust reference and
  against the Python port in conformance mode. Counts toward the coverage gate.
- `reference-deviation`: fixture complete and correct against the profile's
  conformance stance, but a claimed implementation fails it. The RFC wins over
  the implementation, so the scenario is kept, the runner defers it (not a
  failure, not stable coverage) and the justification is recorded below. It
  becomes `stable` when every claimed port passes it; the two remaining
  core cases are held back by the Python port, not by Rust.
- `draft`: needs a runner/SUT-interface feature or a contract decision.

## PKCE profile folded into core

The standalone `pkce` profile was retired: its two MUST requirements
`RFC7636-4.4.1-missing-challenge` and `RFC7636-4.6-wrong-verifier` were backed
only by unexecutable drafts with an unbound `{{code}}` placeholder. Their
assertions are covered by stable `core` requirements:
`RFC7636-4.4.1-missing-challenge` by `RFC7636-4.1-code-challenge-required` with
`scenarios/core/pkce/missing-challenge.yaml`, and the `invalid_grant` on a
mismatched verifier by `RFC7636-4.3-verifier-mismatch` with
`scenarios/core/pkce/wrong-verifier.yaml`. The S256 derivation half of RFC 7636
4.6 is separately covered by `RFC7636-4.6-s256-verify` with
`scenarios/core/token/code-exchange-succeeds.yaml`; the retired 4.6-wrong-verifier
requirement's code-exchange assertion was not itself stable, so the fold retains
it only through 4.3-verifier-mismatch's identical invalid_grant assertion. No
PKCE requirement was dropped and no requirement is counted twice. The
`core`-profile MUST/MUST NOT denominator remains 45; contract-wide the
MUST/MUST NOT denominator drops from 335 to 333 (see `docs/STATUS.md`). See
`requirements/rfc7636-core.yaml` for the supersession note.

## Documented non-coverage (no scenario by design)

These requirements carry no scenario because they are either RFC MAYs or
implementation-specific policy, never a server conformance MUST. The runner's
coverage gate is computed over all core requirements, so these remain outside
the stable set and are absent from the CI ratchet.

| Requirement | Level | Reason |
|---|---|---|
| RFC8252-8.12-as-may-block-embedded-user-agent | MAY | The MUST NOT binds native apps, not the server; blocking is optional. |
| RFC9700-2.6-http-upgrade-redirect-308 | MAY | Implementation-specific inbound HTTP-to-HTTPS redirect policy, not an RFC MUST. |
| RFC9700-2.6-https-enforcement-disableable | MAY | Implementation configuration (local development), not an RFC MUST. |
| RFC9700-4.13-forwarded-proto-trusted | MAY | Reverse-proxy policy; RFC covers proxy sanitization, not X-Forwarded-Proto semantics. |
| RFC9700-4.13-forwarded-proto-untrusted | SHOULD | Implementation consequence of section 4.13, not a literal server requirement. |

## Still-uncovered requirements (need an owner-gated extension)

| Requirement | Level | Missing extension |
|---|---|---|
| RFC9700-2.1.1-code-replay-revokes-tokens | SHOULD | Still uncovered under `core` (introspection is token-lifecycle scope); covered under `token-lifecycle` by `token-lifecycle.revocation.code-replay-revokes-tokens` (stable) and the `-no-refresh-grant` variant (reference-deviation), see `docs/security-review-batch-1.md`. |

## Draft scenarios

| Scenario | Requirements | Missing feature |
|---|---|---|
| core.authorize.require-state | RFC9700-4.7-require-state-* | Per-client `require_state` flag is not modelled in the seed schema (SUT interface change; owner-gated because all four ports must implement it; see "SUT interface changes" below). |
| core.token.error-no-store | RFC6749-5.1-no-store | Contract decision, see the attribution section below. Demoted from stable: RFC 6749 5.1 states no-store for successful token responses only, so asserting it on errors is not an RFC MUST. |

## Reference deviations (held back by current SUTs)

Two scenarios remain `status: reference-deviation`. Both pass against current
rust-oauth2-server main; both fail against the Python port in conformance mode,
which is what keeps them out of the stable set. Six scenarios that carried this
status because of the Rust reference were promoted to `stable`: Rust main now
passes them and their expectations are RFC-correct.

| Scenario | RFC basis | Python behavior |
|---|---|---|
| core.authorize.response-type-missing | RFC 6749 4.1.2.1 (error returned by redirect once client_id and redirect_uri validate) | answers `unsupported_response_type` on the redirect instead of `invalid_request`. |
| core.token.dual-auth-rejected | RFC 6749 2.3 (clients MUST NOT use more than one authentication method), 5.2 invalid_request | returns 200 when credentials arrive in both the Basic header and the body. |

`core.pkce.plain-method-rejected` is a deliberate local-policy scenario, not an
RFC MUST: rejecting `plain` altogether is the profile's S256-only stance
(RFC 7636 4.2 makes `plain` a server MAY to support). It is `stable` because
both Rust and Python reject it, and it is kept rather than dropped because the
fixture is a correct conformance check for the profile's S256-only policy. Its
`method-without-challenge` sibling's cited clause is miscast:
`requirements/rfc7636-core.yaml` pins it to RFC 7636 4.2, but that section
defines the transformation methods and does not state that a method sent
without a `code_challenge` must fail; the actual basis is RFC 7636 4.4.1
(missing `code_challenge` when PKCE is required). That requirement citation is
a follow-up to re-cite or re-id.

## Hardening profile

`profiles/hardening.yaml` lists RFC6749-4.1.3-wrong-redirect-uri and
RFC9700-4.5-code-replay (both MUST). Both scenarios are draft (no stable
coverage, 0 stable of 2); `coverage --profile hardening` reports them as
PROVISIONAL ONLY, not uncovered, and `runner/test/coverage-gate.test.ts` fails
if either loses its scenario. They are outside the core profile and not
promoted by this card.

core.token.wrong-redirect-uri is the only scenario for
RFC6749-4.1.3-wrong-redirect-uri. core.token.code-redirect-uri-mismatch cites a
different requirement (RFC6749-4.1.3-redirect-uri-mismatch, core); both stay.

## RFC6749-5.1-no-store attribution

RFC 6749 section 5.1 states the Cache-Control no-store / Pragma no-cache MUST
for responses containing tokens, credentials or other sensitive information,
i.e. success responses. The section 5.2 error example shows the same headers
but states no separate MUST. core.token.success-no-store is the genuine
attribution of the MUST; core.token.error-no-store asserted an error-response
header as an RFC MUST, which the RFC does not say, so it is draft.

Decision for the contract owner: either (a) add a distinct requirement for
error-response cacheability at level SHOULD/policy and re-attribute
error-no-store to it, or (b) accept it as a conservative MUST. Until decided,
Rust omitting Cache-Control on error responses is not an RFC violation.

## Runner and SUT-interface changes (part 3/3)

Landed in this card:

1. Session reuse in `login-and-authorize`: the runner logs in once per user per
   run and replays the session cookie. Runner-only, no SUT interface change.
   Reason: SUTs rate limit logins (the Rust reference answers
   `/auth/login?error=too_many_attempts` after about 8 logins), which made
   `code-exchange-succeeds` and `code-wrong-client-auth` pass alone but fail in
   a full core run. A refused login now fails the scenario with the SUT's
   redirect in the error instead of being mistaken for a code-less
   authorization result.
2. Scenarios needing an authorization code (code-issued, token exchange, PKCE
   verify, code single-use) are promoted to stable; they use `{{code}}`
   capture/interpolation already in the runner.

SUT interface changes (owner-gated; not implemented here):

- `with.loginPath`: the login form path (`/auth/login` on the Rust reference)
  is a scenario parameter, not declared in `contract/sut-interface.md`. Proposed:
  declare the login endpoint and its `username`/`password` fields in the SUT
  contract so all four ports implement the same form.
- `require_state`: a per-client seed setting (`examples/seed.yaml`
  `clients[].require_state`) so core.authorize.require-state can select an
  enforcing client. Every port must implement it.
- No scheme/enforcement toggle exists for HTTP-to-HTTPS upgrade or
  X-Forwarded-Proto behavior; those requirements stay documented non-coverage.

## Validation against the Rust reference

Measured on a freshly started seeded Rust SUT (PR 424), conformance mode, with
the public URL set to `http://localhost:8080` (`OAUTH2_PUBLIC_URL` and
`OAUTH2_SERVER_PUBLIC_BASE_URL` both set) so its issuer equals the seed's
`issuer`; full `conformance run --profile core`:
executed=43 passed=41 failed=0 deferred=2 (the two drafts) against
rust-oauth2-server main 1f31593. The earlier PR 424 baseline was passed=33
deferred=10 (8 reference-deviation, 2 draft); all eight Rust-held deviations
now pass.
Measure against a fresh SUT per run: a long-lived instance degrades across
repeated runs (SQLite in-memory pool "no such table", login rate limit).

Python port (python-oauth2-server main 7ee94ed, conformance mode):
raw outcomes (all eight scenarios treated as stable) executed=43 passed=40
failed=2 deferred=1. Of the eight, six pass; the two failures are
`core.authorize.response-type-missing` and `core.token.dual-auth-rejected`,
which therefore stay `reference-deviation`. The runner converts failures of
non-stable scenarios to `deferred` (`runner/src/runner.ts`), so the final-status
run with this PR's statuses reports executed=43 passed=40 failed=0 deferred=3
(the two retained reference-deviations plus one draft).

RFC9207-2.1-iss-form-urlencoded is covered by `core.authorize.iss-form-urlencoded`,
which uses the runner's `expect.redirect.formEncodedQuery` raw-Location
assertion (distinct from the decoded `redirect.query` comparison in
core.authorize.code-issued): the raw `iss` value must be a valid
application/x-www-form-urlencoded serialization (single occurrence, reserved
characters percent-encoded) that decodes to the seed issuer. Equivalent
encodings such as lowercase hex pass; it is not a byte-for-byte match.
Measured on fresh SUTs at origin/main, conformance mode, issuer
`http://localhost:8080`, full `run --profile core` (44 scenarios, seed
without client `jwks`, see below): rust-oauth2-server 4bc51f3 executed=44
passed=42 failed=0 deferred=2; python-oauth2-server 3a3a59b executed=44
passed=41 failed=0 deferred=3. The new scenario passes on both. Note:
rust-oauth2-server 4bc51f3 rejects the current `examples/seed.yaml` (unknown
client field `jwks`, added by the JWT-helper PR), so the Rust run used the
pre-`jwks` seed; that is a seed-schema gap in the SUT unrelated to this
scenario.

Stable core coverage is 44/55 = 80.0%. CI gates `--min 80` (the recorded
floor, `CORE_STABLE_FLOOR = 44`); `runner/test/coverage-gate.test.ts` proves a
removed stable fixture fails the gate. CI (`runner.yml`) still does not start a
SUT: a SUT job (build the Rust SUT in conformance mode, seed it, run
`conformance run --profile core`) is a follow-up.

Reference-deviation scenarios (2):

- core.authorize.response-type-missing
- core.token.dual-auth-rejected

Both pass against rust-oauth2-server main; both are held back by the Python port.

### Citation discrepancy (follow-up, ids unchanged)

`RFC9700-4.5-code-replay` (hardening) cites RFC 9700 section 4.5, which is
"Authorization Code Injection". Code replay rejection is RFC 6749 4.1.2 /
10.5 and RFC 9700 2.1.1 / 4.2.4 (the core scenario already cites 2.1.1). A
separate requirement follow-up should re-cite or re-id it.
