# Parity report — contract and four implementations

**Date:** 2026-12-07 · **Epic:** P-V1 · **Companion:** [`V1-RELEASE-PLAN.md`](V1-RELEASE-PLAN.md)

All numbers below are pinned to these commits. Nothing in this report was measured at any other revision.

| Repository | Commit measured | Role |
|---|---|---|
| `ianlintner/oauth2-conformance` | `c847947b266a0b786f9a1a83bf2fae1824e6566d` | contract (main) |
| `ianlintner/rust-oauth2-server` | `a49239e0f9a4b0fc4fed887f007d46f824a7e81d` | reference implementation (v1.1.0 + 33 commits) |
| `ianlintner/python-oauth2-server` | `f9266bfc0c63cb48751e623055032ba6cc59c2be` | port |
| `ianlintner/typescript-oauth2-server` | `a2d046db9b263062a0130088b6f4e98b6c813d83` | port |
| `ianlintner/go-oauth2-server` | `6ff955f9be4252fe018f88e843ea43864fec466d` | port |

Method: each SUT was started in conformance mode from its `origin/main` and the contract runner executed every
profile (claimed or not) against contract main, plus each port's pinned contract commit. A static source audit
(grep of non-test source, spot-read at the cited line) produced the feature-depth matrix. Raw runner JSON, logs,
exact commands and the static evidence are kept in the program's local record (`reports/2026-12-p-v1/`); they are
not committed here. `docs/STATUS.md` remains the generated source of truth for contract counts.

## 1. Executive summary

1. **The contract is broad but not yet deep.** 291 scenario memberships across 11 profiles, but only 158 are
   `stable`. 134 of 324 MUST/MUST NOT requirements (41%) have a stable scenario. Only `core` clears 90%.
   111 scenarios are `draft`, most blocked on runner helpers (DPoP/JAR/client-assertion signing) or SUT-interface
   capabilities (clock, restart, multi-instance, mTLS listener, storage fault, step-up login).
2. **Every port passes every stable scenario in the profiles it claims, at its own pin.** All four claim the same
   five profiles (`core`, `token-lifecycle`, `oidc-basic`, `extended-grants`, `sender-constrained`); TypeScript also
   claims `operations`. The pins lag main by 12–25 commits and are not uniform (`b762092`, `c10e6d1`, `22561c2`).
3. **At contract main, nobody passes everything.** Stable pass counts (158 stable scenarios): Rust 144, Python 139,
   TypeScript 132, Go 118. A large share of the Rust/Python failures are harness configuration (no `--sut-config`
   for metrics, mock IdP or mTLS) and seed drift, not missing features — see §3.3.
4. **Feature depth splits two and two.** Static feature rows present (Y of 89): Rust 78, Python 79, TypeScript 55,
   Go 53. Python is at reference parity. TypeScript and Go are core-complete but lack whole RFC families
   (RFC 9728, RFC 9701, RFC 9470, key rotation, admin API; TypeScript also RFC 8705 on `main`; Go also OIDC session
   claims, `/ready`, `/events`, social login).
5. **The reference is not fully RFC-correct.** 22 scenarios carry `reference-deviation`. 8 of them now pass on all
   four implementations (stale status, promotable); 10 remain open on Rust with **no fix card**, because the epic
   that owns them (R-10) is gated behind the agent/A2A breadth epics. Static audit adds two more reference gaps
   (no RFC 8628 `slow_down`; `private_key_jwt` RS256-only).
6. **Seed drift blocks mechanical pin bumps.** None of the four SUTs boots with the contract-main seed (each
   rejects new sections such as `mtls`, `protected_resources`, `acr_levels`, `tls_client_auth_subject_dn`).
7. **Release readiness is low outside Rust.** Rust ships tagged releases and GHCR images. The contract, Python,
   TypeScript and Go have no tags, no CHANGELOG and no release workflow; Python, TypeScript and Go have **no
   LICENSE** file, which blocks any public 1.0 claim.
8. **CI does not yet enforce parity.** Conformance is not a required check on Rust; TypeScript requires `core`
   only; contract CI collects no port runner reports, so `STATUS.md` shows claims without pass counts and the
   `docs/ports/*.yaml` snapshots are stale (`985fef7`).

Bottom line: we are roughly one contract-stabilisation phase and one per-port catch-up phase away from a
defensible v1.0. Adding new RFC profiles first would widen the draft backlog without moving any port closer.

## 2. Contract coverage by profile

From generated `docs/STATUS.md` at `c847947` (counts are profile memberships; a scenario in two profiles counts
twice). `validate` on that commit: 288 scenario files, 437 requirements, 11 profiles.

| Profile | MUST/MUST NOT with a stable scenario | Stable | Ref-dev | Draft | Scenarios | CI coverage gate |
|---|---|---:|---:|---:|---:|---|
| `core` | 41/45 **91%** | 40 | 2 | 2 | 44 | `--min 80` |
| `token-lifecycle` | 34/41 **83%** | 30 | 6 | 1 | 37 | none |
| `operations` | 13/18 **72%** | 15 | 0 | 12 | 27 | `--min 55` |
| `resource` | 10/15 **67%** | 18 | 8 | 9 | 35 | `--min 55` |
| `hardening` | 10/18 **56%** | 22 | 5 | 14 | 41 | `--min 45` |
| `sender-constrained` | 9/22 **41%** | 12 | 0 | 23 | 35 | none |
| `oidc-basic` | 11/30 **37%** | 13 | 0 | 6 | 19 | none |
| `extended-grants` | 6/61 **10%** | 8 | 1 | 42 | 51 | none |
| `pkce` | 0/2 0% | 0 | 0 | 2 | 2 | none |
| `admin-api` (optional) | 0/46 0% | 0 | 0 | 0 | 0 | none |
| `fapi2` (optional) | 0/26 0% | 0 | 0 | 0 | 0 | none |
| **Total** | **134/324 (41%)** | **158** | **22** | **111** | **291** | |

Where the 111 drafts are stuck (from scenario notes and the `*-gaps.md` / `*-coverage.md` residual sections):

| Profile | Drafts | Dominant blocker | Owner |
|---|---:|---|---|
| `extended-grants` | 42 | client-assertion and JAR signing helpers, seeded client JWKs; device clock (`slow_down`, `expired_token`) | runner, then SUT |
| `sender-constrained` | 23 | DPoP proof helper with `ath` / `nonce` / second key; SUT nonce-required mode; clock; multi-instance; restart | runner first |
| `hardening` | 14 | signing/JWK helpers, session/login, rate-limit timing | runner |
| `operations` | 12 | durable store in conformance mode (9), `storage-fault` endpoint, configurable provider base URL, one owner decision (`return_to`) | SUT |
| `resource` | 9 | seed fixtures (4), browser/session step-up (4) | runner and SUT |
| `oidc-basic` | 6 | `auth_time` through code exchange, signed `id_token_hint` fixture, session/logout | SUT and runner |
| `core`, `pkce`, `token-lifecycle` | 5 | seed fixtures, one matcher; `pkce` was split from `core` and never stabilised | contract |

SUT capability advertising (live `GET /conformance/capabilities`): Rust `dpop-nonce-mode`; Python `test-clock`,
`dpop-nonce-mode`; TypeScript serves `/conformance/storage-fault`; Go none beyond the base interface. No SUT
advertises restart, multi-instance, mTLS listener, key rotation, step-up login or mock-IdP base URL.

## 3. Measured pass rates per port and profile

### 3.1 Stable scenarios only, contract main `c847947`

Cells are `passed/stable`; **bold** marks a profile with a stable failure. `—` means the profile has no stable
scenarios. Claimed profiles are marked `●`.

| Profile | Rust (ref) | Python | TypeScript | Go |
|---|---|---|---|---|
| `core` | 40/40 ● | 40/40 ● | 40/40 ● | 40/40 ● |
| `token-lifecycle` | 30/30 ● | **29/30** ● | 30/30 ● | 30/30 ● |
| `oidc-basic` | **12/13** ● | **12/13** ● | 13/13 ● | 13/13 ● |
| `extended-grants` | 8/8 ● | 8/8 ● | 8/8 ● | 8/8 ● |
| `sender-constrained` | **9/12** ● | **9/12** ● | **8/12** ● | **8/12** ● |
| `operations` | **5/15** | **5/15** | 15/15 ● | **0/15** |
| `resource` | 18/18 | **17/18** | **3/18** | **2/18** |
| `hardening` | 22/22 | **19/22** | **15/22** | **17/22** |
| `pkce`, `admin-api`, `fapi2` | — | — | — | — |
| **Total stable** | **144/158 (91%)** | **139/158 (88%)** | **132/158 (84%)** | **118/158 (75%)** |

### 3.2 Including reference-deviation and draft scenarios

`passed/executed` per profile across every status. Drafts and reference deviations never change a verdict; a
non-stable failure is reported by the runner as `deferred`.

| Profile (executed) | Rust | Python | TypeScript | Go |
|---|---|---|---|---|
| `core` (44) | 42 | 41 | 43 | 43 |
| `token-lifecycle` (37) | 37 | 34 | 36 | 36 |
| `oidc-basic` (19) | 12 | 12 | 14 | 13 |
| `extended-grants` (51) | 15 | 18 | 19 | 28 |
| `sender-constrained` (35) | 15 | 13 | 13 | 13 |
| `operations` (27) | 5 | 5 | 17 | 0 |
| `resource` (35) | 22 | 24 | 7 | 6 |
| `hardening` (41) | 32 | 28 | 29 | 29 |
| `pkce` (2) | 0 | 0 | 0 | 0 |
| **Total (291)** | **180 (62%)** | **175 (60%)** | **178 (61%)** | **168 (58%)** |

The totals sit within 12 scenarios of each other (168–180) and hide the split: Rust/Python gain on `resource`;
TypeScript/Go gain on draft `extended-grants` and TypeScript on `operations`, while Go scores 0 on
`operations`. With 111 drafts mostly *deferred* rather than failed, the all-status number measures the contract's immaturity more than the ports'.

### 3.3 How to read the failures (harness vs implementation)

Measurement caveats that change interpretation:

- **Seed drift.** No SUT boots with the contract-main seed. Rust/Python were driven with the pinned seed;
  TypeScript/Go with the main seed minus the sections they reject. Exact errors:
  Rust `unknown field 'tls_client_auth_subject_dn'`; Python `unknown field(s) mtls, protected_resources`;
  TypeScript `seed: unknown property "mtls"`; Go `field acr_levels not found … field protected_resources not found`.
- **No SUT config.** Rust/Python ran without `--sut-config` (as their CI does); TypeScript `operations` ran with
  its CI's `sut-config.operations.yaml` (metrics families + mock IdP).

Classification of every stable failure at main:

| Failure | Ports | Classification |
|---|---|---|
| `operations.runtime.metrics-*` ×4 (unbound `metrics.*` variables) | R, P, G | **Harness**: metrics mapping comes from `--sut-config`; TypeScript passes with one. Go additionally lacks `/ready`, `/events/health` (5 more, real) |
| `operations.social-login.*` ×6–7 | R, P, G | **Harness** for R/P (no mock IdP configured; TypeScript passes with one). **Real** for Go (no social-login surface) |
| `sender-constrained.mtls.*` ×3–4 | all | **Harness** (no mTLS listener configured) for R/P/G; TypeScript also has no RFC 8705 on `main` (PR #45 open), and `mtls.discovery-cert-bound` is a real TypeScript gap |
| `oidc-basic.userinfo.email-profile-scope-claims` | R, P | **Seed**: passes on TypeScript/Go, which ran the main seed; R/P ran the pinned seed |
| `token-lifecycle.jwt.verifiable-with-jwks`, `hardening.jwks.*`, `hardening.key-strength.rsa-2048-floor`, `operations.runtime.ready-conformance-detail` | P | **Needs triage**: Python publishes an empty JWKS and signs HS256 in this harness (`/ready` reports `signing_key_ids: []`, Rust reports `["seed-rs256"]`). Python implements RS256 and rotation statically, so this is likely conformance-mode key provisioning |
| `resource.indicators.client-credentials-multiple-resources` | P, T, G | **Real**: multiple `resource` parameters rejected (P) or not applied to `aud` (T, G) |
| `resource.metadata.*` ×7, `resource.introspection.*` ×5 | T, G | **Real**: RFC 9728 metadata and RFC 9701 JWT introspection absent |
| `resource.indicators.*-resource-aud` ×2 | T, G | **Real**: `resource` not applied to the token audience |
| `hardening.mixup.*` ×5 (RFC 9207 `iss` on fragment/form_post, metadata flag) | T, G | **Real** |
| `hardening.jwks.jwks-cache-headers` | T, G | **Real** |
| `hardening.holes.referrer-policy-on-authorize-pages` | T | **Real** |

Reading the table, the **real** implementation gap set is small for Rust (no confirmed one among stable
scenarios; `social-login.provider-not-configured` returned `invalid_configuration` and must be re-run with a mock
IdP configured before it is classified),
small for Python (multiple resources + conformance-mode signing key), and concentrated in `resource`,
`hardening` and (Go) `operations` for TypeScript and Go.

### 3.4 Pinned versus main

| Port | Pin(s) | Claimed profiles at pin | Stable failures at pin | New stable failures at main in claimed profiles |
|---|---|---|---|---|
| Rust | `b762092` (manifest and CI) | 5 | 0 | 4 (mTLS ×3, seed-dependent OIDC ×1) |
| Python | `b762092` (manifest and CI) | 5 | 0 | 5 (as Rust, plus JWKS ×1) |
| TypeScript | `c10e6d1` (manifest and CI) | 6 | 0 | 4 (mTLS) |
| Go | `b762092` manifest, **`22561c2` CI** | 5 | 4 at CI pin (mTLS) | 0 new |

Go's manifest and CI pin disagree; the manifest is not what CI runs.

## 4. Feature-depth matrix versus the Rust reference

Static presence (Y implemented · P partial · N absent · D descriptive) across 89 capability rows in six groups.
D rows carry a descriptive cell instead of a presence mark (for example the accepted algorithm list, or
"accepted" for JAR `alg=none`); they are not tallied as Y/P/N, so each cell sums to the group's row count.
Presence is not conformance; §3 is the behavioural evidence.

| Group (rows) | Rust | Python | TypeScript | Go |
|---|---|---|---|---|
| Core OAuth / BCP (16) | 16/0/0/0 | 16/0/0/0 | 15/1/0/0 | 15/1/0/0 |
| OIDC core, discovery, logout (16) | 13/1/1/1 | 14/0/1/1 | 9/2/4/1 | 7/1/7/1 |
| Extended grants, PAR/JAR/RAR, DCR (12) | 11/0/1/0 | 11/0/1/0 | 10/0/2/0 | 10/0/2/0 |
| Client auth and sender-constrained (14) | 12/1/0/1 | 13/0/0/1 | 8/1/4/1 | 10/1/2/1 |
| Resource and hardening (16) | 12/0/1/3 | 10/1/2/3 | 4/2/6/4 | 5/1/7/3 |
| Operations, persistence, admin (15) | 14/1/0/0 | 15/0/0/0 | 9/2/4/0 | 6/1/8/0 |
| **Total Y (89)** | **78** | **79** | **55** | **53** |

Largest per-port holes:

| Capability | Rust | Python | TypeScript | Go |
|---|---|---|---|---|
| RFC 8705 mTLS client auth / bound tokens | Y | Y | **N** on main (PR #45 open) | Y (no `self_signed_tls_client_auth`) |
| RFC 9728 protected-resource metadata | Y (+`/{id}`) | P (no `/{id}`) | **N** | **N** |
| RFC 9701 JWT introspection | Y | Y | **N** | **N** |
| RFC 9470 step-up | Y | Y | **N** | **N** |
| Signing-key rotation with grace overlap | Y | Y | **N** (single ES256 key) | **N** |
| OIDC `max_age` / `auth_time` / `acr` | Y | Y | Y / Y / P | **N** |
| `/ready`, `/events`, social login | Y | Y | Y | **N** |
| Admin JSON API (`admin-api`, 52 requirements) | Y | Y | P (trusted issuers only) | **N** |
| RSA ≥3072 default for new keys | **N** | **N** | n/a (EC) | **N** |
| Token signing algorithm | RS256 / HS256 | RS256 / HS256 | **ES256 only** | RS256 |

Ports ahead of the reference: device `slow_down` (Python, TypeScript, Go); client-assertion algorithm agility
(Python RS/PS/ES, TypeScript RS256+ES256, Go multi-alg versus Rust RS256-only); EdDSA/ES384 DPoP proofs
(Python, Go); RFC 9101 `invalid_request_object` error code (Python).

Reference features with **no requirement ID** (contract gaps): `at_hash`/`c_hash`, the `claims` request
parameter, `dpop_jkt` authorization-request binding (RFC 9449 §10, only a FAPI 2.0 ID exists),
`mtls_endpoint_aliases` (RFC 8705 §5), `require_pushed_authorization_requests` (RFC 9126 §5/§6), admin keys /
resources / trusted-issuers / devices endpoints, signing key encrypted at rest, and an SSRF guard on outbound
fetches (all four implement one).

Cross-cutting security observation: all four accept an unsigned (`alg=none`) JAR request object from public
clients, mirroring the reference (`handlers/oauth.rs:630`). RFC 8725 §3.1 and FAPI 2.0 favour rejection; this is
an owner decision in the release plan.

## 5. Reference deviations

22 scenarios are `reference-deviation`. Outcomes at `c847947` (✅ pass · `·` deferred):

| Scenario | Rust | Python | TS | Go | Reading |
|---|---|---|---|---|---|
| `token-lifecycle.client-credentials.no-client-auth` | ✅ | ✅ | ✅ | ✅ | stale → promote |
| `token-lifecycle.jwt.header-typ-and-signature` | ✅ | ✅ | ✅ | ✅ | stale → promote |
| `token-lifecycle.refresh.no-client-authentication` | ✅ | ✅ | ✅ | ✅ | stale → promote |
| `token-lifecycle.revocation.code-replay-revokes-access-token-no-refresh-grant` | ✅ | ✅ | ✅ | ✅ | stale → promote (SHOULD) |
| `token-lifecycle.revocation.refresh-cascades-to-access` | ✅ | ✅ | ✅ | ✅ | stale → promote (SHOULD) |
| `resource.indicators.client-credentials-invalid-target-fragment` | ✅ | ✅ | ✅ | ✅ | stale → promote |
| `resource.indicators.client-credentials-invalid-target-relative` | ✅ | ✅ | ✅ | ✅ | stale → promote |
| `hardening.holes.query-access-token-rejected` | ✅ | ✅ | ✅ | ✅ | stale → promote (MAY policy) |
| `core.authorize.response-type-missing` | ✅ | · | ✅ | ✅ | Python deviates |
| `core.token.dual-auth-rejected` | ✅ | · | ✅ | ✅ | Python deviates |
| `extended-grants.device.access-denied` | ✅ | ✅ | · | ✅ | TypeScript lacks device verify helper path |
| `token-lifecycle.revocation.cross-client` | ✅ | · | · | · | ports deferred |
| `hardening.holes.no-third-party-content-on-auth-pages` | · | ✅ | ✅ | ✅ | **Rust open** |
| `hardening.jwt-bcp.alg-allow-list` | · | · | ✅ | ✅ | **Rust open** |
| `hardening.key-strength.rsa-3072-default` | · | · | ✅ | · | SHOULD policy; Rust, Python, Go open |
| `hardening.key-strength.prefer-ec-eddsa` | · | · | ✅ | · | SHOULD policy |
| `resource.introspection.inactive-minimal` | · | ✅ | · | · | **Rust open** (RFC 9701) |
| `resource.introspection.metadata-signing-alg-values` | · | ✅ | · | · | **Rust open** |
| `resource.introspection.signed-verifiable` | · | · | · | · | **Rust open** |
| `resource.introspection.unauthenticated-caller-400` | · | · | · | · | **Rust open** |
| `resource.introspection.wrong-audience-rs-active-false` | · | ✅ | · | · | **Rust open** |
| `resource.metadata.www-authenticate-resource-metadata` | · | · | · | · | **Rust open** (RFC 9728) |

Plus two reference gaps found statically: no RFC 8628 §3.5 `slow_down` (the contract already has
`RFC8628-3.5-slow-down-*`), and `private_key_jwt` restricted to RS256 (`oauth.rs:1647`).

A reference must be RFC-correct to serve as one. Today 10 open Rust deviations and the two static gaps have no
fix card because their owning epic (R-10) is sequenced after the agent/A2A epics.

## 6. Top gaps ranked by user impact and effort

Impact: **H** breaks interoperability or security for real deployments, **M** blocks a required profile claim,
**L** policy/hygiene. Effort: S ≤1 PR, M 2–4 PRs, L ≥5 PRs.

| # | Gap | Where | Impact | Effort | Why this rank |
|---|---|---|---|---|---|
| 1 | Seed drift: SUTs reject the contract-main seed | all four + contract | H | S–M | Blocks every pin bump; nothing else can be measured cleanly until fixed |
| 2 | Port CI runs without `--sut-config`; no report collection into STATUS | contract + all | M | S–M | Turns ~20 harness failures into real signal; makes parity visible |
| 3 | Rust reference deviations: RFC 9701 ×5, RFC 9728 challenge, RFC 8725 alg allow-list, third-party content, `slow_down` | rust | H | M | The reference must be correct before ports chase it |
| 4 | RFC 9207 `iss` on fragment/form_post + metadata flag | ts, go | H | S | Mix-up defence; small change per port |
| 5 | RFC 9728 metadata, RFC 9701 JWT introspection, RFC 8707 audience | ts, go | M | M–L | Entire `resource` profile; Python partial (`/{id}`, multiple resources) |
| 6 | Runner signing helpers (DPoP `ath`/`nonce`, JAR, client assertions) | contract | M | M | Unblocks ~70 drafts in `extended-grants`, `sender-constrained`, `hardening` |
| 7 | TypeScript RFC 8705 mTLS (PR #45 orphaned) and hardening (PR #46 orphaned) | ts | M | S–M | Work exists; needs an owning card and rebase |
| 8 | Go OIDC `max_age`/`auth_time`/`acr`/`prompt` | go | M | M | `oidc-basic` drafts and RFC 9470 depend on it |
| 9 | Go `/ready`, `/events/health`, social login (mock IdP) | go | M | M | `operations` 0/15 |
| 10 | Signing-key rotation with grace overlap | ts, go | M | M | `hardening` rotation set |
| 11 | Unsigned JAR (`alg=none`) accepted from public clients | all | H | S | Security default; needs owner decision |
| 12 | Python conformance-mode signing key (empty JWKS, HS256) | python | M | S | 5 stable failures, likely provisioning |
| 13 | RSA ≥3072 default for new keys | rust, python, go | L | S | Owner crypto policy; contract SHOULD exists |
| 14 | LICENSE / SECURITY.md / CHANGELOG / release workflow | contract, python, ts, go | H (release) | S each | No public 1.0 without a licence |
| 15 | TypeScript critical `cross-spawn` advisory; Rust 22-crate cargo-vet backlog | ts, rust | H (release) | S | Release security gate |

## 7. Repository and release health

| Repo | Main CI | Conformance required? | Open PRs | Open Dependabot alerts | Release state |
|---|---|---|---|---|---|
| contract | green | n/a (`check`, `validate-data` required) | 2 Dependabot (no card) | 5 (fast-uri ×4, minimatch) | no tags; runner `private: true`; no CHANGELOG, no SECURITY.md |
| rust | green; scheduled Nightly Coverage and Weekly Benchmarks **red** | **no** | 6 (#488 hashed-at-rest, #494 jsonwebtoken 12 red, #515 cargo group red on `cargo vet`, #516, #507, #501) | 5 (rsa Marvin, no fix; cookie) | `v1.1.0` (2026-09-21); GHCR images; not on crates.io; crate `repository` URL mismatch |
| python | green | yes | 2 Dependabot | 0 | no tags; GHCR image from main (untagged); PyPI name `oauth2-server` taken; **no LICENSE** |
| typescript | green | `core` only | 4 (#45 mTLS and #46 hardening orphaned) | **4 incl. critical cross-spawn** | no tags, `private: true`, no Dockerfile, no versioned migrations; **no LICENSE** |
| go | green | indirect (inside `verify`) | 6 Dependabot (no card) | 0 | no tags (pseudo-versions only), no image; **no LICENSE** |

Storage/migrations: Rust Flyway-style SQL (34 files, shared verbatim with Python), Go embedded per-backend SQL,
TypeScript **no versioned migrations** (schema created in-store). Storage engine choice is outside the contract.

Program state: the four parity catch-up epics that matter most for v1.0 (R-10, T-10, G-10, V-10) are `idea` and
sequenced after the agent/A2A epics (R-07/T-07/G-07 → C-07 → C-FAPI2 → C-ALG), which are frozen. Nine epic doc
headers disagree with `program.yaml`. Six maintenance cards sit outside any epic.

## 8. Reproduction

- Contract counts: `cd runner && pnpm conformance status --root .. --check` and
  `pnpm conformance validate --scenarios ../scenarios --requirements ../requirements --profiles ../profiles`.
- Per-port runs: `pnpm conformance run --base-url http://localhost:8080 --scenarios ../scenarios --profile <id>
  --contract <sha> --implementation <name> --report <file> [--sut-config <file>]` against each SUT started in
  conformance mode with the contract seed.
- Spot checks performed for this report: seven scenario outcomes re-read from the raw runner JSON for all four
  ports (including the stale-deviation and RFC 9728/9207 rows above), the STATUS table re-read at `c847947`, and
  the Rust `private_key_jwt` RS256 restriction, missing `slow_down` and JAR `alg=none` branch re-read from
  `a49239e` source.
