# hardening coverage (contract v0.9)

Scenarios validated in this record live in `scenarios/hardening/{token-kind,holes,jwt-bcp,mixup,jwks,key-strength}/` (38 scenarios: 22 `stable`, 4 `reference-deviation`, 12 `draft`). The `hardening` profile additionally contains requirements covered by scenarios in other directories; profile-wide totals are reported separately below and come from `docs/STATUS.md`, not from this directory-only run. Requirements live in `requirements/rfc8725-jwt-bcp.yaml`, `mixup-defence.yaml`, `jwks-key-rotation.yaml`, `hardening-holes.yaml` and `hardening-key-strength.yaml`; invariants in `invariants/hardening.yaml`. This is the contract-side validation record; it does not claim that any port implements or claims the profile.

## Reference runs and results

The C-V1-SEED/3 re-measurement of `holes/query-access-token-rejected` is in
`docs/evidence/rust-oauth2-server/hardening.json` (rust `271099d`, `outcome:
pass`, `status: stable`, 32 pass / 10 deferred overall). The table below is the
older directory-only run at `ba50d26` and is retained as history; its Rust
`pass` for this scenario was previously recorded under `reference-deviation`.

| SUT | SHA | Command (from `runner/`) | Result |
|---|---|---|---|
| Rust reference | `ba50d265281dfe5ba0987b30e49f620a631d9232` (`origin/main`, prebuilt debug binary) | `pnpm conformance run --base-url http://127.0.0.1:18087 --scenarios ../scenarios/hardening --implementation rust-oauth2-server --report <scratch>/hardening-rust-full.json` | 38 executed, **29 pass, 0 fail, 9 deferred** (`verdict=pass`) |
| Python port | `d18b45d39d63ef3d3fe83b85470319f3abe3b4d9` (`origin/main`, throwaway worktree) | same with `--base-url http://127.0.0.1:18088` and `--implementation python-oauth2-server` | 38 executed, **28 pass, 0 fail, 10 deferred** (`verdict=pass`) |

Both SUTs were started in conformance mode with a trimmed copy of `examples/seed.yaml` (a `signingKeys` entry was added for Python; the mTLS client fixture is not understood by either binary at these SHAs), with a seed issuer of `http://localhost:8080` and test-only secrets through the environment. `GET /conformance/capabilities` reported `["dpop-nonce-mode"]` on Rust and `["test-clock","dpop-nonce-mode"]` on Python: **neither advertises `key-rotation`**, so all four `jwks/*` rotation drafts stay `draft` with or without the runner helper.

The nine Rust deferrals are:

- four `jwks/*` rotation drafts (`kid-unique-across-rotation`, `new-tokens-use-new-kid`, `old-key-published-during-grace`, `old-key-retired-after-grace`) — missing `key-rotation` capability;
- `jwt-bcp/cross-jwt-confusion` — draft awaiting mutually exclusive JWT-kind validation rules;
- four RFC/policy deviations: `holes/no-third-party-content-on-auth-pages`, `jwt-bcp/alg-allow-list`, `key-strength/prefer-ec-eddsa`, `key-strength/rsa-3072-default`.

Python defers two scenarios Rust passes (`jwt-bcp/key-confusion-hs-with-public-key` and `jwt-bcp/signature-before-claims`, both 429 from the invalid-client limiter). These Python-only deferrals are port findings (Python epic), not contract status changes — Python does not claim `hardening`.

## Scenario inventory

Observations are per scenario at the SHAs above. A scenario is `stable` only when it passes on Rust; no scenario was promoted on a Python pass alone. A group row reports the uniform result of its members.

| Scenario | Status | Rust | Python |
|---|---|---|---|
| `token-kind/refresh-and-id-token-not-bearer` | stable | pass | pass |
| `holes/clickjacking-framing-protection` | stable | pass | pass |
| `holes/clickjacking-csp-also` | stable | pass | pass |
| `holes/referrer-policy-on-authorize-pages` | stable | pass | pass |
| `holes/client-id-not-resource-identity` | draft | pass | pass |
| `holes/no-third-party-content-on-auth-pages` | reference-deviation | deferred | pass |
| `holes/query-access-token-rejected` | stable | pass | pass (older run) |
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
| `pqc/default/pq-default-server-created` (Branch B cross-directory profile member) | draft | deferred: no `pq-default` capability; no ML-DSA-65 default key/advertisement on the classical-only reference at rust `271099d` (see [`docs/pqc-coverage.md`](pqc-coverage.md)) | not run (no Python port claim of `pqc`) |

## Coverage gate

`pnpm conformance coverage --scenarios ../scenarios --requirements ../requirements --profiles ../profiles --profile hardening` reports **18/36 requirements covered (50%)**, up from 17/36 (47.2%) solely because the MAY-level `holes/query-access-token-rejected` scenario is now `stable`; its assertions and its requirement level are unchanged, and the MUST/MUST NOT ratio in `docs/STATUS.md` stays 10/18 (56%). CI gates this overall ratio at `--min 45` next to the core 80 and operations/resource 55 lines in `.github/workflows/runner.yml`. The separate `docs/STATUS.md` profile row reports **23 stable / 4 `reference-deviation` / 15 draft** scenarios and **10/18 (56%) MUST/MUST NOT with a stable scenario**; those figures count profile members across all scenario directories (the extra stable/covered member is `RFC6749-4.1.3-invalid-client`, covered by a `core.*` scenario outside `scenarios/hardening`; the extra draft members are the Branch B cross-directory `pqc/default/pq-default-server-created` scenario plus the already-existing cross-directory drafts `core/token/wrong-redirect-uri.yaml` and `rfc9700/code-replay.yaml`, which cover `RFC6749-4.1.3-wrong-redirect-uri` and `RFC9700-4.5-code-replay` from elsewhere in `scenarios/`) and must not be attributed to the directory-only run above.

The 90% MUST target is **not met**. Eight MUST/MUST NOT requirements have no stable scenario anywhere in the profile; each is listed below with its owning port epic. No level or assertion was weakened to inflate coverage; the local key-strength policies remain SHOULD and are not attributed to RFC 8725.

| Blocking requirement | Level | Provisional scenario(s) | Owner and reason |
|---|---|---|---|
| `RFC6749-4.1.3-wrong-redirect-uri` | MUST | `core.token.wrong-redirect-uri` | R-10: reference does not claim this under the profile; scenario is `draft`. |
| `RFC8725-3.1-alg-allow-list` | MUST | `hardening.jwt-bcp.alg-allow-list` | R-10: discovery advertises HS256 as token/id-token/request-object signing alg (reference deviation). |
| `RFC8725-3.1-key-algorithm-confusion` | MUST NOT | `hardening.jwt-bcp.key-confusion-hs-with-public-key` | R-10: passes on Rust but remains draft until claim-validation rules and reference coverage are claimed; Python defers on 429 (Python epic finding). |
| `RFC8725-3.5-hs-secret-entropy` | MUST | `hardening.jwt-bcp.hs-secret-entropy` | R-10: passes on both SUTs but remains draft until reference coverage is claimed. |
| `RFC8725-3.8-issuer-subject-validated` | MUST | `hardening.jwt-bcp.issuer-subject-validated` | R-10: passes on both SUTs but remains draft until reference coverage is claimed. |
| `RFC8725-3.9-audience-validated` | MUST | `hardening.jwt-bcp.audience-validated` | R-10: passes on both SUTs but remains draft until reference coverage is claimed. |
| `RFC8725-3.3-signature-before-claims` | MUST | `hardening.jwt-bcp.signature-before-claims` | R-10: passes on Rust but remains draft; Python defers on 429 (Python epic finding). |
| `RFC9700-4.5-code-replay` | MUST | `rfc9700.code-replay` | R-10: passes on both SUTs but remains draft until reference coverage is claimed. |

## Reference deviations (RFC wins; port fixes tracked in R-10 / Python / T-10 / G-10)

These scenarios are RFC-correct (or explicit local hardening policy) and do not
qualify as `stable` on Rust — four fail their assertion and are reported as
deferred. All stay `reference-deviation`, not `draft`. The MAY-level
`holes/query-access-token-rejected` was promoted on C-V1-SEED/3 because the
current Rust reference passes it (`outcome: pass` in
`docs/evidence/rust-oauth2-server/hardening.json`) and no committed report
records a contrary outcome; its requirement stays MAY, no assertion or level
changed, and the MUST/MUST NOT ratio is unchanged at 10/18.

| Requirement | Scenario | Rust behaviour | Owner |
|---|---|---|---|
| `HARD-HOLE-no-third-party-content-on-auth-pages` (SHOULD NOT, local hardening policy) | `holes/no-third-party-content-on-auth-pages` | Third-party CDN URLs present on the authorization page | R-10 |
| RFC 8725 §3.1/§2.6 (`alg-allow-list`) | `jwt-bcp/alg-allow-list` | Discovery advertises HS256 as a token/id-token/request-object signing alg | R-10 |
| HARD-KEY local policy (SHOULD, NIST SP 800-57/800-131A, CNSA 2.0) | `key-strength/prefer-ec-eddsa` | JWKS has no EC/OKP signing key | R-10 |
| HARD-KEY local policy (SHOULD; RSA-2048 → 3072 keygen deviation) | `key-strength/rsa-3072-default` | Generated RSA signing key is 2048 bits, below the local 3072-bit floor | R-10 |

The RFC 8725 §3.2 MUST NOT `< 2048` floor (`rsa-2048-floor`) passes on both SUTs; the 3072 default is a local policy and never attributed to the RFC. The `HARD-KEY-*` local policies cite NIST SP 800-57 / 800-131A and CNSA 2.0, not RFC 8725.

## Documented residual (no owner decision needed to ship the contract)

| Gap | Draft scenarios | Where the fix belongs |
|---|---|---|
| `key-rotation` (contract §7.14) absent on both SUTs | 4 `jwks/*` rotation drafts | R-10/Python/T-10/G-10 implement the capability and advertise it; promotion follows a passing reference run. |
| RFC 8725 §3.1 algorithm allow-list, §2.6 key confusion and §3.x claims validation gaps | `jwt-bcp/{alg-allow-list,cross-jwt-confusion,key-confusion-hs-with-public-key,explicit-typ,audience-validated,issuer-subject-validated,hs-secret-entropy,signature-before-claims}` | R-10 claim-validation/promotion work; no level or assertion was weakened. Python 429 deferrals (`key-confusion-hs-with-public-key`, `signature-before-claims`) are tracked as Python port findings. |
| RFC 6749 §4.1.3 / RFC 9700 §4.1.3 wrong-redirect and invalid-client behaviour | `RFC6749-4.1.3-wrong-redirect-uri` (draft `core.token.wrong-redirect-uri`), `holes/client-id-not-resource-identity` | R-10; `client-id-not-resource-identity` passes on both but stays draft until reference coverage is claimed under the profile. |
| Code-replay and sender-constrained token-kind claims | `RFC9700-4.5-code-replay` (draft `rfc9700.code-replay`), `token-kind/refresh-and-id-token-not-bearer` requirement | R-10; already passing on both, pending reference claim. |

## Cross-SUT note

Within `scenarios/hardening/`, Rust passes all 22 stable hardening scenarios at the current main `271099d` re-measurement (21 in the older recorded run). Python passes those 21 as well as the reference-deviation `holes/no-third-party-content-on-auth-pages` (deferred on Rust) and `holes/query-access-token-rejected` (now promoted; passing on both), while deferring two scenarios Rust passes (`key-confusion-hs-with-public-key`, `signature-before-claims`, both 429-limited). Neither port claims `hardening` in `conformance.yaml` at the recorded SHAs; the milestone closes when the capability gaps are implemented and all four ports claim and pass the profile in CI. T-10 and G-10 are inactive cut tickets; no consumer ticket or release is created by this record.

## Forward note

TLS hybrid key exchange `X25519MLKEM768` is a post-quantum transport concern tracked separately in C-PQ; no hardening requirement asserts it here and this card does not change key-exchange behavior.
