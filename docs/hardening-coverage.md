# hardening coverage (contract v0.9)

Scenarios live in `scenarios/hardening/{token-kind,holes,jwt-bcp,mixup,jwks,key-strength}/`. Requirements live in `requirements/rfc8725-jwt-bcp.yaml`, `mixup-defence.yaml`, `jwks-key-rotation.yaml`, `hardening-holes.yaml` and `hardening-key-strength.yaml`; invariants in `invariants/hardening.yaml`. This is the contract-side validation record; it does not claim that any port implements or claims the profile.

## Reference runs and results

| SUT | SHA | Command (from `runner/`) | Result |
|---|---|---|---|
| Rust reference | `ba50d265281dfe5ba0987b30e49f620a631d9232` (`origin/main`, prebuilt debug binary) | `pnpm conformance run --base-url http://127.0.0.1:18087 --scenarios ../scenarios/hardening --implementation rust-oauth2-server --out <scratch>/hardening-rust-full.json` | 38 executed, **29 pass, 0 fail, 9 deferred** (`verdict=pass`) |
| Python port | `d18b45d39d63ef3d3fe83b85470319f3abe3b4d9` (`origin/main`, throwaway worktree) | same with `--base-url http://127.0.0.1:18088` and `--implementation python-oauth2-server` | 38 executed, **28 pass, 0 fail, 10 deferred** (`verdict=pass`) |

Both SUTs were started in conformance mode with a trimmed copy of `examples/seed.yaml` (a `signingKeys` entry was added for Python; the mTLS client fixture is not understood by either binary at these SHAs), with a seed issuer of `http://localhost:8080` and test-only secrets through the environment. `GET /conformance/capabilities` reported `["dpop-nonce-mode"]` on Rust and `["test-clock","dpop-nonce-mode"]` on Python: **neither advertises `key-rotation`**, so all five `jwks/*` rotation scenarios stay `draft` with or without the runner helper. The nine deferred Rust scenarios are the five rotation drafts plus `holes/no-third-party-content-on-auth-pages`, `holes/query-access-token-rejected`, `jwt-bcp/alg-allow-list`, `jwt-bcp/cross-jwt-confusion`, `key-strength/prefer-ec-eddsa` and `key-strength/rsa-3072-default` (the five non-rotation RFC/policy gaps overlap the 5 existing `reference-deviation` cases; one further defer is a draft). Python additionally defers `jwt-bcp/key-confusion-hs-with-public-key` and `jwt-bcp/signature-before-claims` because its invalid-client limiter returns `429` after earlier negative JWT checks; that is a port finding (Python epic), not a contract status change — Python does not claim `hardening`.

## Scenario inventory

Observations are per scenario at the SHAs above. A scenario is `stable` only when it passes on Rust; no scenario was promoted on a Python pass alone.

| Scenario | Status | Rust | Python |
|---|---|---|---|
| `token-kind/refresh-and-id-token-not-bearer` | stable | pass | pass |
| `holes/clickjacking-framing-protection` | stable | pass | pass |
| `holes/clickjacking-csp-also` | stable | pass | pass |
| `holes/referrer-policy-on-authorize-pages` | stable | pass | pass |
| `holes/client-id-not-resource-identity` | draft | pass | pass |
| `holes/no-third-party-content-on-auth-pages` | reference-deviation | deferred | pass |
| `holes/query-access-token-rejected` | reference-deviation | deferred | deferred |
| `jwt-bcp/alg-allow-list` | reference-deviation | deferred | deferred |
| `jwt-bcp/alg-none-assertion-rejected` | stable | pass | pass |
| `jwt-bcp/audience-validated` | draft | pass | pass |
| `jwt-bcp/cross-jwt-confusion` | draft | deferred | deferred |
| `jwt-bcp/explicit-typ` | draft | pass | pass |
| `jwt-bcp/header-key-injection` | stable | pass | pass |
| `jwt-bcp/hs-secret-entropy` | draft | pass | pass |
| `jwt-bcp/issuer-subject-validated` | draft | pass | pass |
| `jwt-bcp/key-confusion-hs-with-public-key` | draft | pass | deferred (429) |
| `jwt-bcp/signature-before-claims` | draft | pass | deferred (429) |
| `mixup/*` (11 scenarios) | stable | pass | pass |
| `jwks/jwks-cache-headers`, `jwks/no-private-material`, `jwks/token-header-kid-present` | stable | pass | pass |
| `jwks/kid-unique-across-rotation`, `jwks/new-tokens-use-new-kid`, `jwks/old-key-published-during-grace`, `jwks/old-key-retired-after-grace` | draft | deferred (no `key-rotation`) | deferred (no `key-rotation`) |
| `key-strength/rsa-2048-floor` | stable | pass | pass |
| `key-strength/prefer-ec-eddsa` | reference-deviation | deferred | deferred |
| `key-strength/rsa-3072-default` | reference-deviation | deferred | deferred |

## Coverage gate

`pnpm conformance coverage --scenarios ../scenarios --requirements ../requirements --profiles ../profiles --profile hardening` reports **17/35** requirements covered by `stable` scenarios (48.6%); CI gates the profile at `--min 45`, next to the core 80 and operations/resource 55 lines in `.github/workflows/runner.yml`). [`STATUS.md`](STATUS.md) reports 22 stable / 5 `reference-deviation` / 14 draft scenarios and 10/18 (56%) MUST/MUST NOT requirements covered. The 90% MUST target is **not met**: eight MUST requirements have no stable scenario, all for documented reference gaps or missing capabilities (below). No level was weakened to inflate coverage; the local key-strength policies remain SHOULD and are not attributed to RFC 8725.

## Reference deviations (RFC wins; port fixes tracked in R-10 / Python / T-10 / G-10)

These scenarios are RFC-correct (or explicit local hardening policy) and fail on Rust; they stay `reference-deviation`, not `draft`.

| Requirement | Scenario | Rust behaviour | Owner |
|---|---|---|---|
| `HARD-HOLE-no-third-party-content-on-auth-pages` (SHOULD, local hardening policy) | `holes/no-third-party-content-on-auth-pages` | Third-party CDN URLs present on the authorization page | R-10 |
| RFC 9700 §4.3.2 (`query-access-token-rejected`, MAY) | `holes/query-access-token-rejected` | Access token accepted in a query parameter | R-10 |
| RFC 8725 §3.1/§2.6 (`alg-allow-list`) | `jwt-bcp/alg-allow-list` | Discovery advertises HS256 as a token/id-token/request-object signing alg | R-10 |
| HARD-KEY local policy (SHOULD, NIST SP 800-57/800-131A, CNSA 2.0) | `key-strength/prefer-ec-eddsa` | JWKS has no EC/OKP signing key | R-10 |
| HARD-KEY local policy (SHOULD; RSA-2048 → 3072 keygen deviation) | `key-strength/rsa-3072-default` | Generated RSA signing key is 2048 bits, below the local 3072-bit floor | R-10 |

The RFC 8725 §3.2 MUST NOT `< 2048` floor (`rsa-2048-floor`) passes on both SUTs; the 3072 default is a local policy and never attributed to the RFC. The `HARD-KEY-*` local policies cite NIST SP 800-57 / 800-131A and CNSA 2.0, not RFC 8725.

## Documented residual (no owner decision needed to ship the contract)

| Gap | Draft scenarios | Where the fix belongs |
|---|---|---|
| `key-rotation` (contract §7.14) absent on both SUTs | 4 `jwks/*` rotation drafts | R-10/Python/T-10/G-10 implement the capability and advertise it; promotion follows a passing reference run. |
| RFC 8725 §3.1 algorithm allow-list, §2.6 key confusion and §3.x claims validation gaps | `jwt-bcp/{alg-allow-list,cross-jwt-confusion,explicit-typ,audience-validated,issuer-subject-validated}` | R-10; no level or assertion was weakened. `hs-secret-entropy` and `signature-before-claims` also need a stable no-429 sequence on Python. |
| RFC 6749 §4.1.3 / RFC 9700 §4.1.3 wrong-redirect and invalid-client behaviour | `holes/client-id-not-resource-identity`, `RFC6749-4.1.3-wrong-redirect-uri` requirement | R-10; scenario `client-id-not-resource-identity` passes on both but stays `draft` until reference coverage is claimed under the profile. |
| Code-replay and sender-constrained token-kind claims | `RFC9700-4.5-code-replay`, `token-kind/refresh-and-id-token-not-bearer` requirement | R-10; already passing on both, pending reference claim. |

## Cross-SUT note

Rust passes all 22 stable hardening scenarios. Python passes all 22 stable scenarios plus two `reference-deviation` scenarios (`no-third-party-content-on-auth-pages`, and previously-passing discovery checks) and defers four because of per-process rate limiting. Neither port claims `hardening` in `conformance.yaml` at the recorded SHAs; the milestone closes when the capability gaps are implemented and all four ports claim and pass the profile in CI.

## Forward note

TLS hybrid key exchange `X25519MLKEM768` is a post-quantum transport concern tracked separately in C-PQ; no hardening requirement asserts it here and this card does not change key-exchange behavior.
