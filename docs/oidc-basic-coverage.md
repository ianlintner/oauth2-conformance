# oidc-basic coverage (contract v0.3)

Scenarios live in `scenarios/oidc-basic/`, invariants in
`invariants/oidc-basic.yaml`. Every scenario cites requirement ids from
`requirements/oidc-core.yaml` (part 1/3) and
`requirements/oidc-logout-completeness.yaml`.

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
| prompt | max-age-and-auth-time | OIDC-3.1.2.1-max-age-reauthenticates, OIDC-3.1.2.1-auth-time-claim (MUST) | draft |
| logout | metadata-end-session | RPINIT-2-end-session-endpoint-metadata (MUST) | stable |
| logout | metadata-backchannel | BCL-2.1-metadata-supported-flags (MUST) | stable |
| logout | metadata-frontchannel | FCL-2-metadata-supported-flags (MUST) | stable |
| logout | session-ended | RPINIT-2-logout-ends-session (MUST) | stable |
| logout | post-logout-redirect-state-echo | RPINIT-2-post-logout-redirect-registered-exact, RPINIT-2-state-echoed-on-redirect (MUST) | draft |
| logout | post-logout-redirect-unregistered-rejected | RPINIT-2-post-logout-redirect-unregistered-rejected, RPINIT-2-post-logout-redirect-registered-exact (MUST) | draft |
| logout | backchannel-logout-token-claims | BCL-2.4-logout-token-claims, BCL-2.4-logout-token-no-nonce, BCL-2.5-post-form-logout-token, BCL-2.2-sid-when-session-required (MUST) | draft |
| logout | frontchannel-logout-iframes | FCL-2-iframe-with-iss-sid, FCL-2-registered-uri-only (MUST) | draft |
| logout | id-token-hint-signature-validated | RPINIT-2-id-token-hint-signature-validated (MUST) | draft |
| logout | backchannel-only-logged-in-clients | BCL-2.6-only-registered-clients-notified (MUST) | draft |
| logout | registration-uri-validated | FCL-2-registration-uri-validated (MUST) | draft |
| logout | id-token-hint-aud | RPINIT-2-logout-id-token-hint-aud (MUST) | draft |

Coverage: 22 of 40 requirements have a `stable` scenario, 15 provisional
(draft-covered), 3 uncovered (all SHOULD-level: `RPINIT-2-no-redirect-
without-hint-or-client`, `BCL-2.4-logout-token-explicit-typ`,
`BCL-2.7-receiver-failure-nonfatal`). `status --check` reports 18 stable
scenarios / 9 draft. `coverage --profile oidc-basic` reports 22/40 (55%).

`coverage --profile oidc-basic --must-only` reports 15/30 (50%): 15 MUST /
MUST-NOT requirements with a `stable` scenario, 15 provisional
(draft-covered). The 6 logout scenarios that Slice 5 authored/rewrote are
intentionally `draft`: drafts add zero `stable` coverage, so this number is
unchanged by Slice 5. The `--must-only` denominator counts the profile's 30
MUST + MUST-NOT entries; the `at_hash` SHOULD does not inflate it. There is no
`--min` gate on oidc-basic in CI, so this percentage is reported for the
record, not gated.

## Live dual-SUT validation (Rust + Python)

Command (from `runner/`, against each fresh SUT seeded from a logout-aware
seed — `examples/seed-logout.yaml` for the logout scenarios, with a
`--sut-config` whose `logoutReceiver` origin is
`http://127.0.0.1:8099/backchannel-logout`):

```bash
pnpm conformance run --base-url http://localhost:8080 \
  --scenarios ../scenarios --requirements ../requirements \
  --profile oidc-basic --sut-config "$TMPDIR/logout-sut-config.yaml" \
  --report "$TMPDIR/rust-oidc-logout.json"
```

- Rust `ianlintner/rust-oauth2-server` `origin/main` @ `a343197e40e558286f64c81da0513bae9fea21a9`:
  oidc-basic 25 executed / 18 pass / 0 fail / 7 deferred.
- Python `ianlintner/python-oauth2-server` `origin/main` @ `b3f95b4f3cd0d9f29322626bdbc62bfc0ebaa937`:
  oidc-basic 25 executed / 18 pass / 0 fail / 7 deferred.

Both pass `metadata-end-session`, `metadata-backchannel`, `metadata-frontchannel`,
`session-ended`, and `at-hash`. `registration-uri-validated` defers on both
(DCR disabled in conformance mode: `POST /connect/register` answers 403
`access_denied`), and `max-age-and-auth-time` defers on both (id_token omits
`auth_time` at code redemption). The six `use: logout` scenarios remain
`draft` until the Rust port accepts the logout seed fields, validates the
`id_token_hint` signature before acting, scopes `post_logout_redirect_uris`,
and filters back-channel notification to logged-in clients. This leaves
oidc-basic at 15/30 (50%) MUST / MUST-NOT with a stable scenario.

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
- **id_token_hint signature validation (draft)**: the
  `id-token-hint-signature-validated` scenario forges a hint by adding a claim
  (keeping `sub` intact) so the JWS signature no longer matches; its assertion
  is `statusNot: [301,302,303,307,308]` + `redirectNot`, so a conformant OP
  that shows an error/HTML page (rather than a pinned `400`) is accepted, while
  a SUT that ignores the signature but accepts `sub` is caught by the
  distinguishing-negative unit test.
- **JWT capture improvements**: `captureValue` JSON-stringifies JWT array and
  object claims, enabling `aud` array capture and assertion.

## Remaining dependencies for `stable` promotion

| Scenario | Blocker |
|---|---|
| max-age-and-auth-time | Both reference SUTs omit `auth_time` when minting an id_token at code redemption (`IdTokenClaims::new` defaults `auth_time: None`; the token exchange never sets it). Needs a SUT-side fix to carry the session auth_time through the code exchange. |
| registration-uri-validated | Both reference SUTs disable DCR in conformance mode (`POST /connect/register` answers 403 `access_denied`), so the URI decision cannot be exercised live. Promote to stable only once live dual-SUT DCR passes. |
| logout.* (6 scenarios) | Rust `origin/main` still lacks the logout seed fields (`conformance.rs`), `id_token_hint` signature validation, `post_logout_redirect_uris` scoping, and logged-in-RP filtering (`oidc_logout.rs`). O4 = Option A keeps `examples/seed-logout.yaml` separate. Promote only after the Rust logout seed/handler fix lands plus live Rust + Python evidence. |
| logout.id-token-hint-aud | Needs a signed-token fixture (runner signs or SUT provides a test key) for the foreign-audience `id_token_hint`. |

## Invariants

`invariants/oidc-basic.yaml` names 19 invariants, one per measurement-ready
cross-scenario property (id-token claim shape, prompt/session control,
UserInfo, discovery and logout-hint validation); it does not yet name a new
invariant per later requirement (e.g. `at_hash` is cited by the scenario note
as `INV-OIDC-AT-HASH`). Like the core and token-lifecycle catalogs they are
declarative; the runner has no trace layer yet, so invariants are cited by
scenario notes rather than wired into trace checks.
