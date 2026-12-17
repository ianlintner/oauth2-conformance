# resource coverage (contract v0.8)

Scenarios live in `scenarios/resource/{indicators,metadata,introspection,step-up}/`.
Requirements live in `requirements/rfc8707-resource-indicators.yaml`,
`rfc9728-protected-resource-metadata.yaml`, `rfc9701-jwt-introspection.yaml` and
`rfc9470-step-up.yaml`; invariants in `invariants/resource.yaml`. Ticket 4 added
the optional protected-resource registry and step-up SUT capabilities
(`contract/sut-interface.md` §7.11–7.13). This is the contract-side validation
record for the whole resource tree; it does not claim that any port implements
the capabilities the drafts need.

## Reference runs and results

| SUT | SHA | Command (from `runner/`) | Result |
|---|---|---|---|
| Rust reference | `4932c0d80fdd02848412f0ee73555f4278d2daaa` (`origin/main`, prebuilt debug binary under `target/debug/`) | `mise exec node@26.8.2 -- pnpm conformance run --base-url http://127.0.0.1:18083 --scenarios ../scenarios --profile resource --implementation rust-oauth2-server --report <scratch>/resource-rust.json` | 35 executed, **19 pass, 0 fail, 16 deferred** (`verdict=pass`) |
| Python port | `21e7cffa8ce1034227bb49b29f5a9742a172d20a` (`origin/main`, throwaway worktree) | same with `--base-url http://localhost:18087` and `--implementation python-oauth2-server` | 35 executed, **24 pass, 1 fail, 10 deferred** (`verdict=fail`) |

Both SUTs were started in conformance mode with a trimmed copy of
`examples/seed.yaml` supplied via `OAUTH2_CONFORMANCE_SEED` (the mTLS client
fixture and the new C-08 seed fields are not understood by either binary at
these SHAs). Test-only secrets were supplied through the environment. The
Python issuer was `http://localhost:18087` to match its port; the literal
HTTPS checks in `metadata/jwks-uri-scheme` compare against the seed issuer's
scheme, so an HTTP issuer still exercises the clause as specified by the
contract cut (see the HTTP-issuer note below). The Python failure is
`indicators/client-credentials-multiple-resources`: its token endpoint returns
400 for a request carrying two `resource` parameters, so the aud-array
assertion cannot run — a port gap, not a contract status change (Python does
not claim `resource` in `conformance.yaml`).

## Scenario inventory

Every row maps one or more requirements to one scenario; `pass`/`fail`/
`deferred` are the observed outcomes at the SHAs above. A scenario is
`stable` only when it passes on Rust; no scenario was promoted on a Python
pass alone.

| Requirement (level) | Scenario | Status | Rust | Python |
|---|---|---|---|---|
| RFC8707-2-resource-param-authz, RFC8707-2-resource-value-form, RFC8707-2.2-token-request-resource, RFC8707-3-aud-reflects-resource | `indicators/authorization-code-resource-aud` | stable | pass | pass |
| RFC8707-2-resource-invalid-target | `indicators/client-credentials-invalid-target-fragment` | stable | deferred (4932c0d) → pass (271099d) | no data (no committed report) |
| RFC8707-2-resource-invalid-target | `indicators/client-credentials-invalid-target-relative` | stable | deferred (4932c0d) → pass (271099d) | no data (no committed report) |
| RFC8707-2-resource-invalid-target | `indicators/client-credentials-invalid-target-unregistered` | draft | deferred | deferred |
| RFC8707-3-multiple-resources-aud-array, RFC8707-2-resource-param-authz | `indicators/client-credentials-multiple-resources` | stable | pass | fail |
| RFC8707-2.2-no-resource-default-policy | `indicators/client-credentials-no-resource-default-policy` | stable | pass | pass |
| RFC8707-2.2-token-request-resource, RFC8707-2-resource-value-form, RFC8707-3-aud-reflects-resource | `indicators/client-credentials-resource-aud` | stable | pass | pass |
| RFC8707-refresh-resource-not-widened, RFC8707-2.2-resource-subset-of-authorized | `indicators/refresh-resource-not-widened` | draft | deferred | pass |
| RFC9701-4-accept-jwt-returns-jwt | `introspection/accept-jwt-returns-jwt` | stable | pass | pass |
| RFC9701-5-inactive-minimal | `introspection/inactive-minimal` | reference-deviation | deferred | pass |
| RFC9701-5-iss-aud-iat | `introspection/iss-aud-iat` | stable | pass | pass |
| RFC9701-6-metadata-signing-alg-values | `introspection/metadata-signing-alg-values` | reference-deviation | deferred | pass |
| RFC9701-5-no-sub-exp-toplevel | `introspection/no-sub-exp-toplevel` | stable | pass | pass |
| RFC9701-5-signed-verifiable | `introspection/signed-verifiable` | reference-deviation | deferred | deferred |
| RFC9701-5-token-introspection-claim | `introspection/token-introspection-claim` | stable | pass | pass |
| RFC9701-5-typ-header | `introspection/typ-header` | stable | pass | pass |
| RFC9701-4-caller-authentication-required | `introspection/unauthenticated-caller-400` | reference-deviation | deferred | deferred |
| RFC9701-3-rs-audience-scoping, RFC9701-5-inactive-minimal | `introspection/wrong-audience-rs-active-false` | reference-deviation | deferred | pass |
| RFC9728-2-authorization-servers-issuers | `metadata/authorization-servers-issuers` | stable | pass | pass |
| RFC9728-2-bearer-methods-supported | `metadata/bearer-methods-supported` | stable | pass | pass |
| RFC9728-2-jwks-uri-https | `metadata/jwks-uri-scheme` | stable | pass | pass |
| RFC9728-7.5-no-secrets-in-metadata | `metadata/no-secret-members` | stable | pass | pass |
| RFC9728-3.1-path-insertion | `metadata/path-insertion` | draft | deferred | deferred |
| RFC9728-3.3-resource-identical | `metadata/resource-identical-to-identifier` | stable | pass | pass |
| RFC9728-2-resource-member | `metadata/resource-member-no-fragment` | stable | pass | pass |
| RFC9728-3.2-unknown-resource-404 | `metadata/unknown-resource-not-found` | draft | pass | pass |
| RFC9728-3-well-known-200 | `metadata/well-known-200-json` | stable | pass | pass |
| RFC9728-5.1-www-authenticate-resource-metadata | `metadata/www-authenticate-resource-metadata` | reference-deviation | deferred | deferred |
| RFC9470-5-acr-values-supported-metadata | `step-up/acr-values-supported-metadata` | stable | pass | pass |
| RFC9470-3-insufficient-user-authentication-challenge | `step-up/insufficient-user-authentication-challenge` | draft | deferred | deferred |
| RFC9470-6.2-introspection-acr-auth-time | `step-up/introspection-acr-auth-time` | draft | deferred | deferred |
| RFC9470-6.1-jwt-at-acr-auth-time | `step-up/jwt-at-auth-time` | draft | deferred | deferred |
| RFC9470-4-authz-max-age | `step-up/max-age-reauthenticates` | stable | pass | pass |
| RFC9470-4-stepup-new-token-not-reused | `step-up/new-token-old-auth-time-unchanged` | draft | deferred | deferred |
| RFC9470-5-authz-acr-values | `step-up/unmet-acr-values-error` | draft | deferred | deferred |
Coverage: `pnpm conformance coverage --scenarios ../scenarios --requirements
../requirements --profiles ../profiles --profile resource` reports 21/36
requirements covered by `stable` scenarios (58.3%; the CI gate floors this to
`--min 55`, next to the core 80 and operations 55 lines in
`.github/workflows/runner.yml`). [`STATUS.md`](STATUS.md) reports 20 stable /
6 `reference-deviation` / 9 draft scenarios and 10/15 (67%) MUST/MUST NOT
requirements covered. The 90% MUST target is **not met**: five MUST
requirements have no stable scenario, all for documented reference gaps or
missing capabilities (below). No level was weakened to inflate the figure.

C-V1-SEED/3 re-measured the two invalid-target scenarios against the current
Rust reference main `271099d`: both now pass and were promoted to `stable`.
Evidence is committed in `docs/evidence/rust-oauth2-server/resource.json`
(`outcome: pass`, `status: stable`); no committed report records a contrary
outcome (no Python/TS/Go `resource` report exists, so outcomes are `no data`).
The older run at `4932c0d` had deferred both; the Rust column above now shows
both the historical `4932c0d` outcome and the `271099d` re-measurement that
justified promotion.

## Reference deviations (RFC wins; port fixes tracked in R-10/T-10/G-10)

These scenarios are RFC-correct and fail on Rust; they stay
`reference-deviation`, not `draft`. The RFC text is authoritative and the Rust
behaviour is the gap:

| Requirement | Scenario | Rust behaviour | Owner |
|---|---|---|---|
| RFC9701-4-caller-authentication-required | `introspection/unauthenticated-caller-400` | Rust refuses anonymous introspection with 401 instead of RFC 9701's required 400 | R-10 |
| RFC9701-5-inactive-minimal | `introspection/inactive-minimal` | Rust answers an unknown token with bare JSON instead of a signed `token-introspection+jwt` carrying only `active: false` (Python passes) | R-10 |
| RFC9701-5-signed-verifiable | `introspection/signed-verifiable` | Rust signs introspection JWTs with HS256 (no `kid`) although the access token and JWKS are RS256, so the response is not verifiable with the published public key | R-10 |
| RFC9701-6-metadata-signing-alg-values | `introspection/metadata-signing-alg-values` | Rust does not publish `introspection_signing_alg_values_supported` in discovery | R-10 |
| RFC9701-3-rs-audience-scoping | `introspection/wrong-audience-rs-active-false` | Rust returns bare JSON with active data for a token issued to another resource (Python passes) | R-10 |
| RFC9728-5.1-www-authenticate-resource-metadata | `metadata/www-authenticate-resource-metadata` | Rust's 401 challenge does not carry the RFC 9728 §5.1 resource-metadata parameter | R-10 |

When Rust keys per-resource metadata by registry id (`/{id}`) instead of the
RFC 9728 §3.1 path insertion, the contract follows the RFC; that difference
remains an epic R-10 item and is why `metadata/path-insertion` is a draft
instead of a deviation.

## Documented residual (owner-facing; no owner decision needed to ship the contract)

Nine drafts remain. Each needs a capability that neither reference implements
at its current `origin/main`; promoting them would either assert behaviour the
SUT cannot produce or pass vacuously.

| Gap | Drafts | Where the fix belongs |
|---|---|---|
| `protected-resource-registry` (contract §7.11): seed a registry of protected resources so invalid-target/unknown-resource and refresh-resource-widening are distinguishable | `indicators/client-credentials-invalid-target-unregistered`, `indicators/refresh-resource-not-widened`, `metadata/unknown-resource-not-found` | R-10/T-10/G-10 implement the seed field and advertise the capability, then the scenarios pass on the reference and can be promoted. `unknown-resource-not-found` currently returns 404 on Rust, but without a seeded registry a 404 for a made-up id proves nothing — it stays draft deliberately. |
| RFC 9728 §3.1 path insertion (contract follows RFC; Rust keys by registry id) | `metadata/path-insertion` | R-10 (and ports) must serve metadata at the RFC-defined path. |
| `step-up-protected-resource` (contract §7.13): enforce the resource's ACR/max-age policy at the protected resource | `step-up/insufficient-user-authentication-challenge` | R-10/T-10/G-10. |
| `step-up-acr-login` (contract §7.12): log in at a chosen ACR, issue `acr`/`auth_time` claims, and keep sessions distinct by ACR | `step-up/jwt-at-auth-time`, `step-up/introspection-acr-auth-time`, `step-up/new-token-old-auth-time-unchanged`, `step-up/unmet-acr-values-error` | R-10/T-10/G-10. Today the runner fails closed with `step-up-acr-login is not configured` rather than passing vacuously. |

`step-up/acr-values-supported-metadata` and `step-up/max-age-reauthenticates`
are already `stable` and pass on both SUTs; no capability is needed for them.

## Requirement-level corrections made in tickets 1–3

The RFCs were read directly; levels were not upgraded to make coverage look
better. Ticket 1 (`3bfd79d`, RFC 8707/9728) changed
`RFC8707-2-resource-param-authz` MUST→MAY,
`RFC8707-2.2-token-request-resource` MUST→MAY,
`RFC8707-2.2-no-resource-default-policy` SHOULD→MAY,
`RFC8707-3-multiple-resources-aud-array` SHOULD→MAY, and split out
`RFC8707-2-resource-value-form` as MUST. Ticket 2 (`d3cf1e8`, RFC 9701)
corrected the `typ` comparison to a media type per RFC 7515 and tightened the
requirement text without raising levels. Ticket 3 (`e33727e`, RFC 9470) set
`RFC9470-4-authz-acr-values` as SHOULD (renamed to
`RFC9470-5-acr-values-supported-metadata`), downgraded
`RFC9470-6.1-jwt-at-acr-auth-time`, `RFC9470-6.2-introspection-acr-auth-time`
and `RFC9470-3-insufficient-user-authentication-challenge` MUST→SHOULD, and
`RFC9470-4-stepup-new-token-not-reused` MUST→MAY. None of these levels was
changed on this card.

## HTTP-issuer note

Literal `https` checks run only against an HTTPS issuer. The contract cut fixes
the behaviour for an HTTP issuer (`http://localhost:8080`, and `18087` here):
scheme-gated clauses assert that the value's scheme equals the seed issuer's
scheme. That is why `metadata/jwks-uri-scheme` passes against an HTTP reference
without weakening its HTTPS requirement for real deployments.

## Cross-SUT note

Rust passes all 20 stable resource scenarios at the current main `271099d`
re-measurement (committed evidence `docs/evidence/rust-oauth2-server/resource.json`;
the older run at `4932c0d` recorded 19 pass / 16 deferred). Python passes 17 of
the 18 stable scenarios in its older recorded run (one port gap noted above);
the two now-promoted invalid-target scenarios had `outcome: pass` in an earlier
ad-hoc run but no committed Python `resource` report, and the 6 remaining
reference-deviation scenarios have no committed report evidence either way.
Neither port claims `resource` in `conformance.yaml` at the recorded SHAs; the
milestone closes when the capability gaps are implemented and all four ports
claim and pass the profile in CI.

