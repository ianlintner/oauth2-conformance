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
| logout | registration-uri-validated | FCL-2-registration-uri-validated (MUST) | draft |
| logout | id-token-hint-aud | RPINIT-2-logout-id-token-hint-aud (MUST) | draft |

Coverage: 22 of 40 requirements have a `stable` scenario, 13 provisional
(draft-covered), 5 uncovered. `status --check` reports 18 stable scenarios /
7 draft. `coverage --profile oidc-basic` reports 22/40 (55%).

`coverage --profile oidc-basic --must-only` reports 15/30 (50%): 15 MUST /
MUST-NOT requirements with a `stable` scenario, 13 provisional (draft-covered)
and 2 uncovered (`RPINIT-2-id-token-hint-signature-validated`,
`BCL-2.6-only-registered-clients-notified`, both catalogued in the
coverage-gate test for Slice 5). The `--must-only` denominator counts the
profile's 30 MUST + MUST-NOT entries; the `at_hash` SHOULD does not inflate it.
There is no `--min` gate on oidc-basic in CI, so this percentage is reported
for the record, not gated.

## Live dual-SUT validation (Rust + Python)

Command (from `runner/`, against each fresh SUT seeded from `examples/seed.yaml`):

```bash
pnpm conformance run --base-url http://localhost:8080 \
  --scenarios ../scenarios --requirements ../requirements \
  --profile oidc-basic --report "$TMPDIR/rust-oidc.json"
```

- Rust `ianlintner/rust-oauth2-server` `origin/main` @ `a343197e40e558286f64c81da0513bae9fea21a9`:
  oidc-basic 25 executed / 18 pass / 0 fail / 7 deferred.
- Python `ianlintner/python-oauth2-server` `origin/main` @ `b3f95b4f3cd0d9f29322626bdbc62bfc0ebaa937`:
  oidc-basic 25 executed / 18 pass / 0 fail / 7 deferred.

Both pass `metadata-end-session`, `metadata-backchannel`, `metadata-frontchannel`,
`session-ended`, and `at-hash`. `registration-uri-validated` defers on both
(DCR disabled in conformance mode: `POST /connect/register` answers 403
`access_denied`), and `max-age-and-auth-time` defers on both (id_token omits
`auth_time` at code redemption). This leaves oidc-basic at 15/30 (50%) MUST /
MUST-NOT with a stable scenario; the 2 uncovered MUSTs are catalogued in the
coverage-gate test for Slice 5.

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
- **JWT capture improvements**: `captureValue` JSON-stringifies JWT array and
  object claims, enabling `aud` array capture and assertion.

## Remaining dependencies for `stable` promotion

| Scenario | Blocker |
|---|---|
| max-age-and-auth-time | Both reference SUTs omit `auth_time` when minting an id_token at code redemption (`IdTokenClaims::new` defaults `auth_time: None`; the token exchange never sets it). Needs a SUT-side fix to carry the session auth_time through the code exchange. Deferred to Slice 5. |
| registration-uri-validated | Both reference SUTs disable DCR in conformance mode (`POST /connect/register` answers 403 `access_denied`), so the URI decision cannot be exercised live. Promote to stable only once live dual-SUT DCR passes. |
| logout.id-token-hint-aud | Needs a signed-token fixture (runner signs or SUT provides a test key) for the foreign-audience `id_token_hint`. |

## Invariants

`invariants/oidc-basic.yaml` names 19 invariants, one per measurement-ready
cross-scenario property (id-token claim shape, prompt/session control,
UserInfo, discovery and logout-hint validation); it does not yet name a new
invariant per later requirement (e.g. `at_hash` is cited by the scenario note
as `INV-OIDC-AT-HASH`). Like the core and token-lifecycle catalogs they are
declarative; the runner has no trace layer yet, so invariants are cited by
scenario notes rather than wired into trace checks.
