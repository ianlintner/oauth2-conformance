# v1.0 feature set, parity plan and release plan

**Date:** 2026-12-07 · **Evidence:** [`PARITY-REPORT.md`](PARITY-REPORT.md) (contract `c847947`, rust `a49239e`,
python `f9266bf`, typescript `a2d046d`, go `6ff955f`) · **Status:** proposal

Approving this document fixes the v1.0 scope. Until then, and afterwards until v1.0 ships, no new contract
profile or RFC-breadth epic starts. Everything below is a proposal: nothing here changes scenarios, the program
plan or any tag.

## 1. Proposed v1.0 feature set

**Recommendation:** v1.0 is "a modern, RFC 9700-aligned OAuth 2.0 / OIDC authorization server with
sender-constrained and audience-restricted tokens, verified identically in four languages". It contains the eight
profiles that the reference implements and every port at least partly implements (all four ports claim five
of them today, TypeScript six; none yet claims `resource` or `hardening`), and nothing that would need new
runner families or new cryptography.

Rationale: every REQUIRED profile below is already authored (requirements + scenarios), already implemented by
the reference, and at least partly implemented by every port. The remaining work is stabilisation and catch-up,
which is measurable. Each OUT item would add a new draft backlog (new helpers, new fixtures, new SUT
capabilities) before the existing 111 drafts are closed.

### REQUIRED for v1.0

| Profile | Today MUST-stable | Notes |
|---|---|---|
| `core` | 91% | Absorbs `pkce` (see below). |
| `token-lifecycle` | 83% | Refresh rotation/family revocation, introspection, revocation, RFC 9068 JWT access tokens, metadata. |
| `oidc-basic` | 37% | ID token, UserInfo, discovery, `max_age`/`auth_time`/`prompt`, RP-initiated / front- / back-channel logout. |
| `extended-grants` | 10% | Device grant, PAR, JAR, RAR, DCR/7592, token exchange, client assertions. All four implement 10–11 of 12 feature rows; the gap is contract stabilisation, not porting. |
| `sender-constrained` | 41% | DPoP (incl. nonce, `ath`, `dpop_jkt`) and RFC 8705 mTLS. |
| `resource` | 67% | RFC 8707, RFC 9728, RFC 9701, RFC 9470. |
| `hardening` | 56% | RFC 8725 JWT BCP, RFC 9207 mix-up, JWKS publication and rotation, key strength, coverage holes. |
| `operations` | 72% | Health/ready/metrics, social login against a mock IdP, persistence across restart/replicas. |

`pkce`: fold its two requirements into `core` (which already carries RFC 7636) and retire the separate profile, or
stabilise its two drafts in place. Either way it stops reporting an empty-profile `fail`.

### OPTIONAL in v1.0 (contract publishes it; no port is required to claim it)

| Profile | Rationale |
|---|---|
| `admin-api` | Product-shaped surface (52 requirements, 0 scenarios), implemented by Rust and Python only. Security properties (CSRF, cookie attributes, no raw secrets in listings, 401 for unauthenticated JSON, audit-write failure) stay MUST *inside* the optional profile. Scenarios are a v1.x epic; Rust/Python may claim it when they exist. |

### OUT — frozen until after v1.0

| Item | Target | Reason |
|---|---|---|
| Signing-algorithm agility (C-ALG: PS256/PS384/ES384/EdDSA keyrings, RSA-3072 default as a MUST) | **v1.1** | Needs keyring and multi-alg helpers in all four. The RSA-3072 *default* lands in v1.0 via `hardening` (below). |
| FAPI 2.0 Security Profile (`fapi2`, requirements only) | **v1.x** (after C-ALG) | Depends on PS256/ES256/EdDSA everywhere and signed JAR only; ships as an optional profile. |
| MCP authorization-server profile | **v1.x** | Small and builds on RFC 9728 (in v1.0); start after v1.0 as an optional profile. |
| Agent / A2A family (C-07: CIMD, ID-JAG, transaction tokens, workload identity, OBO) | **v2** | Fast-moving drafts, listed in `out-of-scope.md`; candidate optional `agents` profile. |
| JWE / encrypted tokens | **v2** | No current port demand; new crypto surface. |
| Post-quantum signing (ML-DSA, hybrid TLS) | **v2** | Depends on agility (v1.1) and library maturity in all four ecosystems. |
| KMS/HSM remote signers | **v1.x** | Implementation feature; no wire change. Not contract scope. |
| `claims` request parameter, pairwise subjects, `check_session` | **v1.x** or never | Rust partial / nobody / superseded. |

### Crypto policy in v1.0

The owner policy "RSA ≥3072 for newly generated keys" lands in v1.0 through the existing `hardening` profile:

- `hardening.key-strength.rsa-2048-floor` stays the MUST (stable today).
- `hardening.key-strength.rsa-3072-default` stays a SHOULD and is promoted from `reference-deviation` to
  `stable` once Rust implements it. SHOULD entries do not gate a profile pass, but the v1.0 port catch-up epics
  implement it in Rust, Python and Go (TypeScript signs with ES256, which satisfies `prefer-ec-eddsa`).
- Making ≥3072 a MUST, and multi-algorithm keyrings, is C-ALG (v1.1).

Two further in-scope security tightenings are proposed for v1.0 (owner decisions D4, D5): reject unsigned
(`alg=none`) request objects by default, and accept PS256/ES256 for `private_key_jwt` in the reference.

### Contract additions inside v1.0 scope (no new RFC)

Reference features within already-required RFCs that lack a requirement ID get one (SHOULD unless the RFC says
MUST): `dpop_jkt` authorization-request binding (RFC 9449 §10), `mtls_endpoint_aliases` (RFC 8705 §5),
`require_pushed_authorization_requests` (RFC 9126 §5/§6), SSRF guard on outbound `jwks_uri` / logout / issuer
fetches (hardening hole; all four implement one), `at_hash` (OIDC Core §3.1.3.6, SHOULD). Signing key encryption
at rest stays an implementation property (documented, not tested).

## 2. Definition of 100% parity

v1.0 parity is reached when **all** of the following hold at one contract commit `P`:

1. **Coverage.** Every REQUIRED profile has a stable scenario for ≥90% of its MUST/MUST NOT requirements; the
   remainder are listed per profile with a reason (untestable black-box, or explicitly deferred to v1.x).
   Proposed stretch: 100% for `core`, `token-lifecycle` and `hardening`.
2. **No untriaged drafts.** Every draft in a REQUIRED profile is either promoted, moved to a v1.x backlog with a
   named blocker, or deleted. Zero `reference-deviation` scenarios in REQUIRED profiles: each is fixed in the
   reference and promoted, or rewritten as a reviewed SHOULD.
3. **Claims.** Rust, Python, TypeScript and Go each claim all eight REQUIRED profiles in `conformance.yaml` at
   `contract: P` (one pin per repo, the same in manifest and CI).
4. **Required CI.** Each repo's `main` ruleset requires a conformance check that runs every claimed profile with
   the canonical SUT config; the check is green on `main` at the release commit.
5. **Deviations.** Any port difference is a `deviations:` entry with scenario ID, reason, reviewer and date, and an
   `until:` version. No silent skips; no deviation on a MUST in `core` or `hardening`.
6. **Visible results.** Port runner JSON reports are collected into the contract and `STATUS.md` shows
   pass/fail/deferred per port × profile (not only claims); `docs/ports/*.yaml` snapshots are current.
7. **Coverage gates.** Contract CI has a `coverage --min 90` gate for each REQUIRED profile.

Acceptance command set (contract, at `P`):

```sh
cd runner
pnpm conformance validate-schemas --root ..
pnpm conformance validate --scenarios ../scenarios --requirements ../requirements --profiles ../profiles
for p in core token-lifecycle oidc-basic extended-grants sender-constrained resource hardening operations; do
  pnpm conformance coverage --scenarios ../scenarios --requirements ../requirements --profiles ../profiles \
    --profile "$p" --min 90
done
pnpm conformance status --root .. --check
```

## 3. Gap-closure plan

Ordering principle: make measurement trustworthy (seed, SUT config, report collection) → unblock drafts with
runner capabilities → promote per profile, validated on Rust and Python → ports catch up behind each promotion
→ certify. Limits follow the program: one active epic per lane, at most two in-flight implementation PRs per repo.

### 3.1 Contract lane (serial)

| # | Epic | Size | Scope | Depends on | Acceptance |
|---|---|---|---|---|---|
| C1 | **C-V1-SEED** — seed, SUT config, report collection | S | Seed compatibility policy (versioned seed with ignorable optional sections, or ports tolerate unknown top-level sections); canonical `sut-config` examples for metrics, mock IdP and mTLS listener; report ingestion into `STATUS.md` (`status --reports`) and automated `docs/ports` snapshot refresh; promote the 8 stale deviations | P-V1 | `status --check` shows per-port pass counts; `validate` OK; 8 scenarios `stable` |
| C2 | **C-V1-RUNNER** — runner helpers + SUT interface v2 | M | DPoP proof helper (`ath`, `nonce`, second key), JAR and client-assertion signing with seeded client JWKs, duplicate-key transport; finalise optional capabilities (clock, restart, multi-instance, storage fault, mTLS listener, step-up login) with capability probes | C1 | `pnpm test` covers each helper with a known match and mismatch; `validate` OK |
| C3 | **C-V1-PROMOTE-A** — `oidc-basic`, `sender-constrained`, `token-lifecycle`, `pkce` | M | Promote drafts validated on Rust + Python; fold `pkce` into `core`; add `dpop_jkt`, `mtls_endpoint_aliases`, `at_hash` requirements | C2 | `coverage --min 90` for the four profiles |
| C4 | **C-V1-PROMOTE-B** — `extended-grants` | L | 42 drafts: device clock cases, PAR, JAR, RAR, DCR, token exchange, assertions; `require_pushed_authorization_requests` requirement; unsigned-JAR requirement per D4 | C3 | `coverage --profile extended-grants --min 90` |
| C5 | **C-V1-PROMOTE-C** — `resource`, `hardening`, `operations` | M | Remaining drafts; SSRF-guard requirement; durable-store conformance mode for persistence scenarios | C4 (data files conflict) | `coverage --min 90` for the three profiles |
| C6 | **C-REL** — contract release engineering | S | Stability policy (§4.1), CHANGELOG, SECURITY.md, runner publish workflow (npm, GHCR image, GitHub Action) exercised by a dry run, release checklist | C5 | workflow dry run green; `npm pack` of the runner installs and runs `--help` |
| C7 | **V-10** — certify v1.0 | M | Pin all four to one commit, required checks in every repo, coverage gates at 90, `v1.0.0-rc.1` tag request, final `v1.0.0` tag request | C6, R-REL, T-REL, G-REL | §2 acceptance set green; STATUS shows four ports passing eight profiles |

### 3.2 Reference lane (Rust + Python)

| # | Epic | Size | Scope | Depends on | Acceptance |
|---|---|---|---|---|---|
| R1 | **R-05** (closing) | S | Close existing card | — | close card done |
| R2 | **R-06** — operations claims + canonical CI config | S | Rust/Python CI pass the canonical `sut-config` (metrics, mock IdP, mTLS listener); seed tolerance per C1; claim `operations` | R-05, C1 | both repos' conformance job green on `operations` at the C1 commit |
| R3 | **R-10** — reference RFC correctness | M | Rust: RFC 9701 introspection ×5, RFC 9728 `WWW-Authenticate` `resource_metadata`, RFC 8725 alg allow-list, no third-party content on auth pages, RFC 8628 `slow_down`, RSA-3072 default, `private_key_jwt` PS256/ES256 (D5), unsigned JAR per D4 | R-06 | the listed `reference-deviation` scenarios pass on Rust; contract promotion card queued |
| R4 | **R-11** — Python fixes + resource/hardening claims | M | Python conformance-mode signing key (non-empty JWKS, RS256), multiple `resource` parameters, `core.authorize.response-type-missing`, `core.token.dual-auth-rejected`, RSA-3072 default; both claim `resource` + `hardening`; Rust ruleset requires conformance | R-10 | both repos claim eight profiles, green, conformance required |
| R5 | **R-REL** — release readiness | M | Rust: cargo-vet backlog (#515), jsonwebtoken 12 (#494), #488 decision, Nightly Coverage/Benchmarks green, crate repository URL. Python: LICENSE, SECURITY.md, CHANGELOG, release workflow, versioned image tags | R-11 | §4.4 checklist ticked for both repos |

### 3.3 TypeScript lane

| # | Epic | Size | Scope | Depends on | Acceptance |
|---|---|---|---|---|---|
| T1 | **T-10** — mTLS + hardening | M | Adopt or redo orphaned PRs #45 (RFC 8705) and #46 (hardening); RFC 9207 `iss` on fragment/form_post + metadata flag; JWKS cache headers; `Referrer-Policy`; signing-key rotation with grace; canonical SUT config and seed tolerance; required check covers all claimed profiles | T-06, C1 | `sender-constrained` and `hardening` stable scenarios green |
| T2 | **T-11** — resource profile | M | RFC 8707 audience, RFC 9728 metadata (`/` and `/{id}`), RFC 9701 JWT introspection, RFC 9470 step-up (`acr` enforcement) | T-10 | `resource` stable scenarios green; claim `resource` + `hardening` |
| T3 | **T-REL** — release readiness | M | LICENSE, SECURITY.md, CHANGELOG, **versioned migrations** (only port without them), Dockerfile + GHCR image, release workflow | T-11 | §4.4 checklist ticked |

The critical `cross-spawn` advisory is maintenance and should be fixed now, not in T-REL.

### 3.4 Go lane

| # | Epic | Size | Scope | Depends on | Acceptance |
|---|---|---|---|---|---|
| G1 | **G-06** — operations | M | `/ready`, `/events/health`, metrics families via canonical config, social login against the mock IdP; seed tolerance; reconcile manifest pin with `conformance-contract.yaml`. **Admin API removed from scope** (optional profile) | G-LOGOUT, C1 | `operations` stable scenarios green; claim `operations` |
| G2 | **G-OIDC** — OIDC session claims | M | `max_age`, `auth_time`, `acr`/`acr_values`, full `prompt` | G-06 | `oidc-basic` drafts that C3 promotes pass |
| G3 | **G-10** — hardening | M | RFC 9207 `iss` + metadata flag, JWKS cache headers, signing-key rotation with grace, RSA-3072 default | G-OIDC | `hardening` stable scenarios green |
| G4 | **G-11** — resource profile | M | RFC 8707 audience, RFC 9728, RFC 9701, RFC 9470 step-up | G-10 | `resource` stable green; claim `resource` + `hardening` |
| G5 | **G-REL** — release readiness | S | LICENSE, SECURITY.md, CHANGELOG, release workflow (binaries + GHCR image), first module tag | G-11 | §4.4 checklist ticked |

Go MongoDB storage is not required (storage engine is outside the contract).

### 3.5 Pin bumps

Each contract promotion epic (C1, C3, C4, C5) ends by queuing one pin-bump card per implementation, chained
behind that repo's running card (CI files conflict). Bump card rule: update the pin in the manifest and the CI job;
every newly stable scenario passes, gets a regression-tested fix, or becomes a dated deviation; report before and
after pass counts.

### 3.6 Elapsed-time estimate

Throughput, done cards per rolling 7-day window (most recent first, last six weeks):

| Board | Weekly done cards | Average |
|---|---|---|
| contract | 14, 13, 13, 1, 12, 4 | ≈ 9.5 (13 over the last three weeks) |
| rust + python (maintenance board, includes Dependabot) | 5, 3, 17, 11, 24, 14 | ≈ 12 |
| typescript | 6, 11, 17, 0, 6, 2 | ≈ 7 |
| go | 9, 11, 8, 1, 2, 3 | ≈ 6 |

The contract lane has closed one epic of about five PRs per week (C-06, C-08, C-09 on 2026-11-29, 12-05, 12-06).
Port epics took one to two weeks each. Every PR waits for an exact-head owner approval, which adds roughly a day
per PR.

| Lane | Epics | Estimate |
|---|---|---|
| contract (critical path) | C1–C7 (one L) | 7–10 weeks |
| reference | R1–R5 | 5–7 weeks |
| typescript | T1–T3 | 4–6 weeks |
| go | G1–G5 | 6–9 weeks |

Honest estimate: contract `v1.0.0-rc.1` around **mid-February 2027**, `v1.0.0` and the port releases **late
February to mid-March 2027**, allowing for the late-December slowdown. The Go lane is the most likely port to
slip; it can start now (G-06 is groomed).

## 4. Major-release plan

### 4.1 Contract `v1.0.0`

What is published (tags remain an owner action):

| Artifact | Target |
|---|---|
| Git tag + GitHub Release | `v1.0.0`, with CHANGELOG and a contract bundle tarball (requirements, scenarios, invariants, profiles, schemas, seed, SUT-config examples) plus SHA-256 checksums |
| Runner on npm | `@ianlintner/oauth2-conformance-runner@1.0.0` (drop `private: true`), published with npm provenance via trusted publishing (no long-lived token) |
| OCI image | `ghcr.io/ianlintner/oauth2-conformance:1.0.0` — runner plus the contract data at the tag, so one image is one contract version |
| GitHub Action | `ianlintner/oauth2-conformance@v1` — composite action: run the listed profiles against a base URL with a SUT config and upload the JSON report |

Stability policy (written into the repo by C-REL):

- **Major:** removing or renaming a requirement or scenario ID; adding a profile to the REQUIRED set; tightening a
  MUST's observable behaviour; breaking change to the seed schema, SUT interface or report schema.
- **Minor:** new stable scenarios in an existing profile; new optional profiles; new optional SUT capabilities;
  new runner features. A minor can turn a previously passing port red; ports pin exact versions and bump
  deliberately.
- **Patch:** fixing a wrong scenario or matcher without changing intent; documentation.
- Stable IDs are immutable once tagged; withdrawn IDs are marked `deprecated` for one minor before removal.
- Ports may still pin a commit SHA between tags.

### 4.2 Port versions

| Repo | Proposed version | Rationale |
|---|---|---|
| Rust (reference) | **v2.0.0** | v1.0 conformance tightens observable behaviour: alg allow-lists, unsigned-JAR rejection by default, RSA-3072 default; plus the hashed-at-rest storage migration (#488) and jsonwebtoken 12. Rejecting requests that 1.x accepted is breaking for clients. **Alternative v1.2.0** if every tightening ships behind an opt-in flag and #488 is forward-compatible. |
| Python | **1.0.0** | First release. |
| TypeScript | **1.0.0** | First release, after versioned migrations exist (a 1.0 without an upgrade path cannot honour semver). |
| Go | **v1.0.0** | First tag; makes the module importable at a stable version without a `/v2` path. |

API-stability statement for each port (added to its README by the R/T/G-REL epics): the public surface is the HTTP
protocol endpoints and their wire behaviour, discovery metadata, configuration keys and environment variables,
the seed and conformance-mode interface, CLI flags and the storage schema (forward-only migrations). Library
internals (Rust crates, Python modules, TypeScript `src/`, Go `internal/`) are not public API.

### 4.3 Packaging targets

| Repo | v1.0 targets | Not in v1.0 |
|---|---|---|
| Rust | GHCR images (existing, + Mongo variants), release binaries amd64/arm64 | crates.io (D9) |
| Python | GHCR image with semver tags; sdist/wheel attached to the GitHub Release | PyPI (`oauth2-server` name is taken; D8) |
| TypeScript | GHCR image (new Dockerfile) | npm package (stays `private`) |
| Go | Module tag; release binaries; GHCR image | — |

All images: SBOM and build provenance attestation attached; multi-arch amd64/arm64.

### 4.4 Release checklist (every repo)

1. LICENSE, SECURITY.md (disclosure address, supported versions) and CHANGELOG present on `main`.
2. Release workflow merged and exercised by a dry run; publishing uses least-privilege jobs and OIDC (no
   long-lived registry tokens).
3. Conformance: claims all eight REQUIRED profiles at the release contract version; conformance check required in
   the `main` ruleset and green at the release commit; deviations reviewed and dated.
4. Security gate:
   - no open critical or high Dependabot alerts (a medium with no upstream fix, such as the `rsa` Marvin
     advisory, needs a dated, documented exception);
   - code-scanning `error` alerts triaged (fixed or dismissed with a reason);
   - Rust `cargo audit`, `cargo deny` and `cargo vet` green; Python `pip-audit`, TypeScript `pnpm audit`, Go
     `govulncheck` green;
   - Dependabot queue drained: no security PR open, no version PR older than 7 days;
   - secret scanning shows zero open alerts.
5. Scheduled workflows on `main` green (Rust Nightly Coverage and Weekly Benchmarks are red today).
6. Version bumped in the manifest, CHANGELOG section written, upgrade notes for any migration.
7. Owner creates the tag; the release workflow publishes; read back the published artifacts and digests.

### 4.5 Ordering

1. Contract `v1.0.0-rc.1` (after C5 and C-REL). Ports bump to the rc and must pass.
2. Contract `v1.0.0` once all four pass the rc in required CI (V-10).
3. Rust `v2.0.0` (reference first).
4. Python `1.0.0`, Go `v1.0.0`, TypeScript `1.0.0` in any order, each gated only on its own checklist.
5. Ports change `contract:` from the commit SHA to `1.0.0` in the same release PR.

## 5. Proposed `program.yaml` diff (not applied)

```diff
 epics:
   P-V1:
-    status: active
+    status: done
+  C-V1-SEED:
+    title: 'Contract v1: seed compatibility, canonical SUT config, port report collection, promote stale deviations'
+    lane: contract
+    status: groomed
+    after: [P-V1]
+    size: S
+  C-V1-RUNNER:
+    title: 'Contract v1: runner signing helpers (DPoP/JAR/assertions) + SUT interface v2 capabilities'
+    lane: contract
+    status: idea
+    after: [C-V1-SEED]
+    size: M
+  C-V1-PROMOTE-A:
+    title: 'Contract v1: promote oidc-basic, sender-constrained, token-lifecycle; fold pkce into core'
+    lane: contract
+    status: idea
+    after: [C-V1-RUNNER]
+    size: M
+  C-V1-PROMOTE-B:
+    title: 'Contract v1: promote extended-grants to >=90% MUST-stable'
+    lane: contract
+    status: idea
+    after: [C-V1-PROMOTE-A]
+    size: L
+  C-V1-PROMOTE-C:
+    title: 'Contract v1: promote resource, hardening, operations; SSRF-guard requirement'
+    lane: contract
+    status: idea
+    after: [C-V1-PROMOTE-B]
+    size: M
+  C-REL:
+    title: 'Contract v1: stability policy, CHANGELOG, SECURITY.md, runner npm/OCI/Action publish workflow'
+    lane: contract
+    status: idea
+    after: [C-V1-PROMOTE-C]
+    size: S
   V-10:
+    title: 'v1.0 parity: pin all four at one commit, required CI, certify, request v1.0.0 tag'
     after:
-    - C-07
-    - R-10
-    - T-10
-    - G-10
+    - C-REL
+    - R-REL
+    - T-REL
+    - G-REL
   C-ALG:
-    status: groomed
+    status: idea          # v1.1
     after:
     - C-09
-    - P-V1
+    - V-10
   C-PQ:
-    status: proposed      # v2, unchanged after: C-ALG
+    status: idea
   C-FAPI2:                # v1.x optional, unchanged after: C-09, C-ALG
   C-MCP:
     after:
     - C-08
-    - P-V1
+    - V-10                # v1.x optional
   C-07:
     after:
-    - C-FAPI2
+    - V-10                # v2; agents profile
   C-JWE:                  # v2, unchanged after: V-10
   C-GAPS:
-    status: idea
+    status: dropped       # absorbed into C-V1-PROMOTE-B/C, R-10, T-10
+  C-ADMIN:
+    title: 'Contract: admin-api optional profile scenarios'
+    lane: contract
+    status: idea          # v1.x
+    after: [V-10]
+    size: M
   R-06:
+    title: 'Rust/Python: operations claims + canonical CI SUT config + seed tolerance'
     after:
     - R-05
-    - C-06
+    - C-V1-SEED
   R-10:
+    title: 'Rust reference RFC correctness (RFC 9701, 9728 challenge, 8725 alg allow-list, slow_down, RSA-3072 default)'
     after:
-    - R-07
-    - C-09
+    - R-06
+  R-11:
+    title: 'Python fixes + Rust/Python resource and hardening claims, conformance required'
+    lane: ref
+    status: idea
+    after: [R-10]
+    size: M
+  R-REL:
+    title: 'Rust v2.0.0 / Python 1.0.0 release readiness'
+    lane: ref
+    status: idea
+    after: [R-11]
+    size: M
   R-07:
     after:
     - R-06
-    - C-07
+    - C-07                # unchanged; now effectively post-v1.0
   T-10:
+    title: 'TS: mTLS (#45) + hardening (#46), RFC 9207 iss, JWKS cache, key rotation'
     after:
-    - T-07
-    - C-09
+    - T-06
+    - C-V1-SEED
+  T-11:
+    title: 'TS resource profile (RFC 8707 aud, 9728, 9701, 9470)'
+    lane: ts
+    status: idea
+    after: [T-10]
+    size: M
+  T-REL:
+    title: 'TS 1.0.0 release readiness (licence, versioned migrations, image, release workflow)'
+    lane: ts
+    status: idea
+    after: [T-11]
+    size: M
   T-ALG:
-    status: groomed
+    status: idea          # v1.1, unchanged after: T-06, C-ALG
   G-06:
+    title: 'Go operations (/ready, /events, metrics, social login via mock IdP); admin API out of scope'
-    status: groomed
+    status: active
     after:
     - G-LOGOUT
-    - C-06
+    - C-V1-SEED
+  G-OIDC:
+    title: 'Go OIDC session claims (max_age, auth_time, acr, prompt)'
+    lane: go
+    status: idea
+    after: [G-06]
+    size: M
   G-10:
+    title: 'Go hardening (RFC 9207 iss, JWKS cache, key rotation, RSA-3072 default)'
     after:
-    - G-07
-    - C-09
+    - G-OIDC
+  G-11:
+    title: 'Go resource profile (RFC 8707 aud, 9728, 9701, 9470)'
+    lane: go
+    status: idea
+    after: [G-10]
+    size: M
+  G-REL:
+    title: 'Go v1.0.0 release readiness (licence, release workflow, image)'
+    lane: go
+    status: idea
+    after: [G-11]
+    size: S
```

G-06 is shown `active` because it can start immediately against the current pin; if the lane limit or C1 ordering
is preferred, keep it `groomed` behind `C-V1-SEED`.

## 6. Decisions requested (recommendation first; each answerable in one line)

| # | Decision | Recommendation | Alternative |
|---|---|---|---|
| D1 | v1.0 profile set | REQUIRED: core, token-lifecycle, oidc-basic, extended-grants, sender-constrained, resource, hardening, operations; OPTIONAL: admin-api; OUT: fapi2, alg agility, PQ, MCP, agents, JWE | Make `extended-grants` partly optional (D2) |
| D2 | `extended-grants` scope | Whole profile REQUIRED | REQUIRED subset (device, PAR, JAR, DCR, assertions); RAR and token exchange OPTIONAL |
| D3 | Parity threshold | ≥90% MUST-stable per REQUIRED profile, 100% for core/token-lifecycle/hardening | 100% everywhere (adds weeks) |
| D4 | Unsigned (`alg=none`) request objects from public clients | Reject by default in v1.0; opt-in compatibility flag | Keep accepting; document as deviation |
| D5 | Reference `private_key_jwt` algorithms | Accept RS256, PS256, ES256 in v1.0 (ports already do) | Leave RS256-only until C-ALG |
| D6 | RSA ≥3072 default | Implement in Rust/Python/Go in v1.0 via `hardening` SHOULD; MUST in C-ALG (v1.1) | MUST in v1.0 |
| D7 | Rust version | v2.0.0 | v1.2.0 with all tightenings opt-in |
| D8 | Python distribution | GHCR image + Release wheels; PyPI deferred (name taken) | Publish to PyPI under a new name now |
| D9 | Rust on crates.io | No for v1.0 | Publish crates |
| D10 | Port licence (Python, TypeScript, Go) | MIT, matching the contract | MIT OR Apache-2.0, matching Rust |
| D11 | Contract publication | npm runner + GHCR image + GitHub Action at v1.0.0 | Git tag + Action only |
| D12 | Seed compatibility | Ports tolerate unknown top-level seed sections (warn), contract versions the seed | Contract ships one seed per profile set |
| D13 | Required conformance checks | Required in all four repos, all claimed profiles | Required only at V-10 |
| D14 | TypeScript PRs #45 and #46 | Adopt into T-10 (rebase, review, finish) | Close and redo |
| D15 | Release ordering | Contract rc → contract 1.0.0 → Rust → others in any order | All five on one day |
| D16 | Apply the §5 program diff | Yes, as written | Yes with G-06 kept `groomed` |
