# oidc-basic coverage (contract v0.3)

See `profiles/oidc-basic.yaml`, `invariants/oidc-basic.yaml`,
`requirements/oidc-core.yaml` and `requirements/oidc-logout-completeness.yaml`.

## Scenario inventory

| Area | Scenario | Requirements | Status |
|---|---|---|---|
| id-token | with-openid-scope | OIDC-3.1.3.1-id-token-on-openid-scope (MUST) | stable |
| id-token | without-openid-scope | OIDC-3.1.3.1-no-id-token-without-openid-scope (MUST NOT) | stable |
| id-token | iss-matches-discovery | OIDC-2-id-token-compact-jwt, OIDC-2-id-token-iss (MUST) | stable |
| id-token | aud-iat-exp-nonce-claims | OIDC-2-id-token-aud, OIDC-2-id-token-iat-exp, nonce echo (MUST) | stable |
| id-token | at-hash | OIDC-3.1.3.6-at-hash (SHOULD) | stable |
| id-token | scope-claims | OIDC-5.4-id-token-scope-claims (SHOULD) | stable |
| userinfo | sub-matches-id-token | OIDC-2-id-token-sub, OIDC-5.3-userinfo-sub (MUST) | stable |
| userinfo | missing-token-401 | OIDC-5.3-userinfo-missing-token-401 (MUST) | stable |
| userinfo | email-profile-scope-claims | OIDC-5.4-userinfo-email-scope, OIDC-5.4-userinfo-profile-scope (SHOULD) | stable |
| userinfo | rejects-client-credentials-token | OIDC-5.3-userinfo-rejects-client-credentials-token (MAY) | stable |
| prompt | prompt-none-requires-login | OIDC-3.1.2.1-prompt-none-login-required (MUST) | stable |
| prompt | prompt-login-reauthenticates | OIDC-3.1.2.1-prompt-login-reauthenticates (SHOULD) | stable |
| prompt | max-age-and-auth-time | OIDC-3.1.2.1-max-age-reauthenticates, OIDC-3.1.2.1-auth-time-claim (MUST) | stable |
| logout | metadata-end-session | RPINIT-2-end-session-endpoint-metadata (MUST) | stable |
| logout | metadata-backchannel | BCL-2.1-metadata-supported-flags (MUST) | stable |
| logout | metadata-frontchannel | FCL-2-metadata-supported-flags (MUST) | stable |
| logout | session-ended | RPINIT-2-logout-ends-session (MUST) | stable |
| logout | post-logout-redirect-state-echo | RPINIT-2-post-logout-redirect-registered-exact, RPINIT-2-state-echoed-on-redirect (MUST) | stable |
| logout | post-logout-redirect-unregistered-rejected | RPINIT-2-post-logout-redirect-unregistered-rejected, RPINIT-2-post-logout-redirect-registered-exact (MUST) | stable |
| logout | backchannel-logout-token-claims | BCL-2.4-logout-token-claims, BCL-2.4-logout-token-no-nonce, BCL-2.5-post-form-logout-token, BCL-2.2-sid-when-session-required (MUST) | stable |
| logout | frontchannel-logout-iframes | FCL-2-iframe-with-iss-sid, FCL-2-registered-uri-only (MUST) | stable |
| logout | id-token-hint-signature-validated | RPINIT-2-id-token-hint-signature-validated (MUST) | stable |
| logout | backchannel-only-logged-in-clients | BCL-2.6-only-registered-clients-notified (MUST) | stable |
| logout | registration-uri-validated | FCL-2-registration-uri-validated (MUST) | draft |
| logout | id-token-hint-aud | RPINIT-2-logout-id-token-hint-aud (MUST) | draft |

The table lists the 25 scenarios under `scenarios/oidc-basic/`. Two stable
scenarios also belong to this profile: `hardening.token-kind.refresh-and-id-token-not-bearer`
and `token-lifecycle.metadata.required-members`. That gives **25 stable, 2 draft**.

Stable scenarios cover **35/40 requirements (87.5%)**. Two are draft-only
(see below); three SHOULDs are uncovered: `RPINIT-2-no-redirect-without-hint-or-client`,
`BCL-2.4-logout-token-explicit-typ` and `BCL-2.7-receiver-failure-nonfatal`.
The mandatory count includes MUST and MUST NOT, not SHOULDs like `at_hash`.

## Previous reference results (before R-12)

At Rust `a343197e40e558286f64c81da0513bae9fea21a9` and Python
`b3f95b4f3cd0d9f29322626bdbc62bfc0ebaa937`, each run reported 18 passes,
0 failures and 7 deferrals across the 25 scenarios then executed. Neither
server included `auth_time` at code redemption. The logout cases still needed
Rust support for the logout seed, hint validation, redirect scoping and client
filtering. Stable coverage was 15/30 mandatory and 22/40 overall.

## Runner extensions

- **Numeric matchers**: `$gt` and `$lt` for numeric claims like `iat` and `exp`.
- **Cross-capture numeric matchers**: `$gtCapture` / `$ltCapture` compare two
  named captures (e.g. `iat < exp`); used by `aud-iat-exp-nonce-claims` and
  `max-age-and-auth-time`.
- **Array/set membership**: `$includes` for `aud` as string or array.
- **Assert step**: an `assert` step with no HTTP request, running against
  capture scope. Uses `source: jwt.<var>.payload` to decode JWT payloads into
  assertion bodies. Supports all matchers including `$absent`, `$nonempty`,
  `$contains`, `$includes`, `$gt`, `$lt`, `$gtCapture`, `$ltCapture`.
- **Session control**: `login-and-authorize` accepts `session: none` /
  `session: create` / `session: reuse`; default is cached reuse with fallback
  to fresh login. It follows SUT post-login authorize redirects (needed when
  the SUT strips one-shot params such as `prompt=login` or `max_age=0`).
- **Logout helper**: `use: logout` with `with.session: reuse` forwards the OP
  session cookie cached by `login-and-authorize` (byte-identical `loginPath`
  / `username` / `password`), and evicts the cache on a 2xx/3xx unless
  `with.keep_session: true`. `session: none` sends no cookie.
- **Logout receiver non-notification primitive**: `LogoutReceiver` records
  every request answered `404` for hitting a non-configured path as an
  `UnexpectedLogoutRequest` (exposed via `unexpectedRequests()`), each carrying
  a monotonic `seq`. `mark()` returns the current event-stream cursor and
  `unexpectedSince(cursor)` returns unexpected requests at or after it.
  `read-logout-token` accepts `with.assertNoRequestOnPath` (a single-slash
  path) plus `with.quietWindowMs` (integer 0..10000, default 500): after the
  expected token arrives it waits the quiet window, then fails closed if any
  in-scope unexpected request hit that path, otherwise returns
  `body.unexpected_path_count: 0`. The count is scoped, never receiver-wide: a
  `with.markOnly: true` step returns `body.cursor` to capture as a baseline,
  and a later step re-supplies it as `with.baselineCursor`, so traffic from
  earlier scenarios cannot leak into (or be missed by) the assertion.
- **id_token_hint signature validation**: the
  `id-token-hint-signature-validated` scenario forges a hint by adding a claim
  (keeping `sub` intact) so the JWS signature no longer matches; its assertion
  is `statusNot: [301,302,303,307,308]` + `redirectNot`, so a conformant OP
  that shows an error/HTML page (rather than a pinned `400`) is accepted, while
  a SUT that ignores the signature but accepts `sub` is caught by the
  distinguishing-negative unit test.
- **JWT capture improvements**: `captureValue` JSON-stringifies JWT array and
  object claims, enabling `aud` array capture and assertion.

## C-V1-PROMOTE-A/8 slice (2026-12-30 UTC)

We ran the scenarios below against
[Rust `164aa5d865ca1ee548d162a26c704ed96454410e`](https://github.com/ianlintner/rust-oauth2-server/commit/164aa5d865ca1ee548d162a26c704ed96454410e)
and [Python `6e671d3e0b802c43334073cbc5cd35227ba8c3d0`](https://github.com/ianlintner/python-oauth2-server/commit/6e671d3e0b802c43334073cbc5cd35227ba8c3d0).
Each server passed **25 distinct scenarios (73 steps)**: the seven targets below
plus all 18 previously stable scenarios. None failed or deferred. The two
excluded drafts were not run and do not count as passes. The results here
are for this slice, not a refresh of historical reports in `docs/reports/`.

The max-age test keeps the ID token check (`auth_time < exp`) and waits two
seconds. Without another login, the same session must yield a code and the
expected state at `max_age=3600` but a login redirect at `max_age=0`. Neither
ignoring the parameter nor always redirecting to login passes this test.

To replay the same set after promotion, use Node 24.6+ and the pinned pnpm from
`runner/`. Run the two batches in the same shell, starting a fresh server for each
(`OAUTH2_CONFORMANCE_MODE=1`, `OAUTH2_CONFORMANCE_SEED` set to the absolute
seed path). Use a new private report directory per server. `--only` selects
requirement IDs. Check per-case outcomes and steps, not just the exit code.

```bash
pnpm install --frozen-lockfile
implementation=rust-oauth2-server  # or python-oauth2-server for the Python run
export NODE_OPTIONS=--dns-result-order=ipv4first
out=$(mktemp -d)
printf 'Private reports: %s\n' "$out"
run_oidc() {
  pnpm conformance run --base-url http://localhost:8080 --profile oidc-basic \
    --implementation "$implementation" --scenarios ../scenarios --requirements ../requirements --contract "$(git rev-parse HEAD)" "$@"
}
# Server seeded with examples/seed.yaml: 19 scenarios, 49 steps.
run_oidc --report "$out/default.json" --only \
BCL-2.1-metadata-supported-flags,FCL-2-metadata-supported-flags,OIDC-2-id-token-aud,OIDC-2-id-token-compact-jwt,OIDC-2-id-token-iat-exp,\
OIDC-2-id-token-iss,OIDC-2-id-token-sub,OIDC-3.1.2.1-auth-time-claim,OIDC-3.1.2.1-max-age-reauthenticates,OIDC-3.1.2.1-nonce-echoed,\
OIDC-3.1.2.1-prompt-login-reauthenticates,OIDC-3.1.2.1-prompt-none-login-required,OIDC-3.1.3.1-id-token-on-openid-scope,\
OIDC-3.1.3.1-no-id-token-without-openid-scope,OIDC-3.1.3.6-at-hash,OIDC-5.3-userinfo-missing-token-401,\
OIDC-5.3-userinfo-rejects-client-credentials-token,OIDC-5.3-userinfo-sub,OIDC-5.4-id-token-scope-claims,OIDC-5.4-userinfo-email-scope,\
OIDC-5.4-userinfo-profile-scope,OIDCDISC-3-userinfo-endpoint,RFC8414-2-authorization-endpoint,RFC8414-2-token-endpoint,RFC8414-3.2-metadata-200,\
RFC8414-3.3-issuer-identical,RFC8725-3.12-cross-jwt-confusion,RFC9700-2.1.1-metadata-advertises-s256,RPINIT-2-end-session-endpoint-metadata,\
RPINIT-2-logout-ends-session
```

Stop the first server. Start a fresh one with `examples/seed-logout.yaml`.
In the same runner shell, run the six logout scenarios (24 steps):

```bash
printf '%s\n' 'logoutReceiver: { origin: http://127.0.0.1:8099, path: /backchannel-logout }' > "$out/receiver.yaml"
run_oidc --report "$out/logout.json" --sut-config "$out/receiver.yaml" --only \
BCL-2.2-sid-when-session-required,BCL-2.4-logout-token-claims,BCL-2.4-logout-token-no-nonce,BCL-2.5-post-form-logout-token,\
BCL-2.6-only-registered-clients-notified,FCL-2-iframe-with-iss-sid,FCL-2-registered-uri-only,RPINIT-2-id-token-hint-signature-validated,\
RPINIT-2-post-logout-redirect-registered-exact,RPINIT-2-post-logout-redirect-unregistered-rejected,RPINIT-2-state-echoed-on-redirect
```

| Scenario (`oidc-basic.*`) | Rust (`164aa5d8`) | Python (`6e671d3e`) | Status |
|---|---|---|---|
| `logout.post-logout-redirect-state-echo` | pass (3/3) | pass (3/3) | `stable` |
| `logout.post-logout-redirect-unregistered-rejected` | pass (3/3) | pass (3/3) | `stable` |
| `logout.backchannel-logout-token-claims` | pass (5/5) | pass (5/5) | `stable` |
| `logout.frontchannel-logout-iframes` | pass (4/4) | pass (4/4) | `stable` |
| `logout.id-token-hint-signature-validated` | pass (4/4) | pass (4/4) | `stable` |
| `logout.backchannel-only-logged-in-clients` | pass (5/5) | pass (5/5) | `stable` |
| `prompt.max-age-and-auth-time` | pass (6/6) | pass (6/6) | `stable` |
| `logout.registration-uri-validated` | not run (registration disabled) | not run (registration disabled) | `draft` |
| `logout.id-token-hint-aud` | not run (missing fixture) | not run (missing fixture) | `draft` |

From `runner/`:

```bash
pnpm conformance coverage --scenarios ../scenarios --requirements ../requirements --profiles ../profiles --profile oidc-basic --must-only
```

`Requirement coverage (MUST/MUST NOT only): 28/30 (93.3%)` — up from 15/30.
The rollout target is 27/30 (90%), not a CI threshold enforced here.
`STATUS.md` rounds to 93%. This change leaves CI thresholds and pins alone.

## Remaining dependencies for `stable` promotion

| Scenario | Blocker |
|---|---|
| logout.registration-uri-validated | The baseline calls to `POST /connect/register` returned 403 `access_denied`. This slice does not enable dynamic registration. The URI checks need live registration on both servers. |
| logout.id-token-hint-aud | The `{{foreignAudIdToken}}` fixture for a signed hint with another audience is not bound. |

## Invariants

`invariants/oidc-basic.yaml` names 19 invariants, one per measurement-ready
cross-scenario property (id-token claim shape, prompt/session control,
UserInfo, discovery and logout-hint validation); it does not yet name a new
invariant per later requirement (e.g. `at_hash` is cited by the scenario note
as `INV-OIDC-AT-HASH`). Like the core and token-lifecycle catalogs they are
declarative; the runner has no trace layer yet, so invariants are cited by
scenario notes rather than wired into trace checks.
