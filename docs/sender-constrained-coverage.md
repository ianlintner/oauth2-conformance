# sender-constrained coverage (contract v0.5 2/3)

35 scenarios, 35 invariants (INV-SC-*). Stable: 21. Draft: 16 (see the dated sections below for the promotion gates). Every one of the 35 catalogued requirements (MUST, SHOULD, MAY) has exactly one scenario. MUST-only coverage for the `sender-constrained` profile is 15/22 (68.2%) after C-V1-PROMOTE-A/7, up from 12/22 (54.5%); the 90% target in the card is NOT reached (see blockers below). Only scenarios that pass live on both Rust and a second port are stable.

Legacy draft intent placeholders such as `{{proof_wrong_typ}}` remain in a few untouched scenarios; every C-V1-PROMOTE-A/2 rewrite captures its proofs with `use: dpop-proof` instead.

| scenario | requirements |
|---|---|
| sender-constrained.abuse.invalid-client-401 | RFC6749-5.2-invalid-client-401 |
| sender-constrained.abuse.invalid-client-rate-limited | RFC9700-2.5-invalid-client-rate-limited-policy |
| sender-constrained.abuse.rate-limit-per-client | RFC9700-2.5-rate-limit-per-client-policy |
| sender-constrained.abuse.success-not-counted | RFC9700-2.5-success-not-counted-policy |
| sender-constrained.dpop.ath-matches-token | RFC9449-7.1-ath-matches-token |
| sender-constrained.dpop.ath-mismatch | RFC9449-7.1-ath-mismatch-rejected |
| sender-constrained.dpop.ath-required | RFC9449-7.1-ath-required |
| sender-constrained.dpop.cnf-jkt-binding | RFC9449-6.1-cnf-jkt-binding |
| sender-constrained.dpop.discovery-alg-values | RFC9449-5.1-as-discovery-alg-values |
| sender-constrained.dpop.forged-nonce | RFC9449-8-forged-nonce-use-dpop-nonce |
| sender-constrained.dpop.htm-binding | RFC9449-4-htm-binding |
| sender-constrained.dpop.htu-binding | RFC9449-4.2-htu-binding |
| sender-constrained.dpop.htu-query-ignored | RFC9449-4.2-htu-query-rejected |
| sender-constrained.dpop.iat-stale | RFC9449-4.2-iat-freshness-window |
| sender-constrained.dpop.introspection-token-type | RFC9449-6.2-introspection-token-type-dpop |
| sender-constrained.dpop.jti-replay | RFC9449-4.3-jti-replay-rejected |
| sender-constrained.dpop.jti-required | RFC9449-4.3-jti-required |
| sender-constrained.dpop.jwk-usable-algorithm | RFC9449-4-jwk-usable-algorithm |
| sender-constrained.dpop.nonce-grace | RFC9449-9-nonce-grace-window |
| sender-constrained.dpop.nonce-response-header | RFC9449-8-nonce-response-header |
| sender-constrained.dpop.nonce-retry | RFC9449-8-nonce-retry-succeeds |
| sender-constrained.dpop.replay-cross-instance | RFC9449-11.1-replay-store-cross-instance |
| sender-constrained.dpop.replay-in-memory | RFC9449-11.1-replay-store-in-memory-floor |
| sender-constrained.dpop.replay-restart | RFC9449-11.1-replay-store-restart-safe |
| sender-constrained.dpop.signature-verified | RFC9449-4-proof-signature-verified |
| sender-constrained.dpop.stale-nonce | RFC9449-9-stale-nonce-use-dpop-nonce |
| sender-constrained.dpop.token-sender-constrained | RFC9700-2.2.1-token-sender-constrained |
| sender-constrained.dpop.token-type-dpop | RFC9449-5-token-type-dpop |
| sender-constrained.dpop.typ-header | RFC9449-4-typ-header-dpop-jwt |
| sender-constrained.dpop.use-dpop-nonce | RFC9449-8-use-dpop-nonce-error |
| sender-constrained.dpop.wrong-key | RFC9449-7.2-wrong-key-rejected |
| sender-constrained.mtls.cnf-x5t | RFC8705-3.1-cnf-x5t-binding |
| sender-constrained.mtls.discovery-cert-bound | RFC8705-3.3-discovery-cert-bound-tokens |
| sender-constrained.mtls.resource-cert-must-match | RFC8705-3-resource-cert-must-match |
| sender-constrained.mtls.tls-client-auth-dn | RFC8705-2.1-tls-client-auth-subject-dn |

## Scenario semantics (remediation of review findings on PR #17)

At the time of this remediation all 35 were draft (historical; see the later sections for the current 12 stable / 23 draft). Semantic guards live in `runner/test/sender-constrained-semantics.test.ts`.

- DPoP resource scenarios (ath-matches-token, ath-mismatch, ath-required, wrong-key, token-sender-constrained) obtain a user-bound token with the `openid` scope (login-and-authorize, then authorization_code with a DPoP proof) because `/oauth/userinfo` rejects client_credentials tokens regardless of sender constraint. ath-mismatch, ath-required and wrong-key run a positive control (correctly bound request returns 200) before the mutated request returns 401, so the rejection can only come from the sender constraint.
- token-sender-constrained now also shows a DPoP-bound token is rejected as a plain Bearer, not just issued.
- mtls.resource-cert-must-match is RFC 8705 certificate binding (token bound to client-cert-a, positive control with client-cert-a, 401 with client-cert-b). mtls.tls-client-auth-dn presents client-cert-a as control (200) and client-cert-wrong-dn (401 invalid_client). Both need the `mtls-request` helper (since delivered; see the RFC 8705 mTLS slice below). Without it an unknown helper defers the scenario.
- htu-query-ignored is distinct from htu-binding: a matching htu with a query on the request URI is accepted; a mismatching htu with a query is rejected.
- Nonce scenarios assert the DPoP-Nonce response header via `capture` (fails when absent). ~~A non-empty-value matcher for headers is a part 3/3 gap.~~ **Delivered (part 3/3):** `expect.headers` now accepts `{ $nonempty: true }` and `{ $regex: "<pattern>" }` matchers in addition to exact string values. `use-dpop-nonce` and `nonce-response-header` now assert `headers['dpop-nonce'] = { $nonempty: true }` on their `use_dpop_nonce` token step, so an empty nonce header fails.
- jwk-usable-algorithm has a valid-proof control plus symmetric-alg and private-key-jwk variants; caveat: the `alg: HS256` override changes only the JOSE header (the proof is still ES256-signed), so a server rejecting on signature verification also passes that step. replay-restart and replay-cross-instance use `sut-restart` / `request-on-instance` helpers (declared in the schema for draft use, not implemented).
- abuse.rate-limit-per-client, abuse.success-not-counted and mtls.cnf-x5t were status-200-only. The abuse pair are now explicit placeholders (notes say NOT coverage); cnf-x5t asserts the `cnf.x5t#S256` claim but not the thumbprint value.
- Runner regression: a capturing-fetch test pins that request headers, content-type and the URL-encoded form body reach the SUT; dropping either in the runner fails it.

## Runner/SUT gaps (draft, part 3/3)

Features the drafts need that the runner or SUT lack today; part 3/3 decides which to build. Scenarios per feature:

- no new runner feature needed, but the SUT must claim the sender-constrained profile and has not been run against it (3): abuse.invalid-client-401, dpop.discovery-alg-values, mtls.discovery-cert-bound
- needs step repetition (loop N times) in the runner (3): abuse.invalid-client-rate-limited, abuse.rate-limit-per-client, abuse.success-not-counted — **runner side delivered (part 3/3):** a step may declare `repeat: { count: N }` to replay its request N times, asserting `expect` on every iteration. The abuse scenarios still need the SUT to actually enforce per-client rate limiting before they can pass (RFC 9700 §2.5 is local policy).
- needs a DPoP proof signing helper (ES256 key with selectable typ/jwk/htm/htu/iat/jti/ath/nonce claims) (26): dpop.ath-matches-token, dpop.ath-mismatch, dpop.ath-required, dpop.cnf-jkt-binding, dpop.forged-nonce, dpop.htm-binding, dpop.htu-binding, dpop.htu-query-ignored, dpop.iat-stale, dpop.introspection-token-type, dpop.jti-replay, dpop.jti-required, dpop.jwk-usable-algorithm, dpop.nonce-grace, dpop.nonce-response-header, dpop.nonce-retry, dpop.replay-cross-instance, dpop.replay-in-memory, dpop.replay-restart, dpop.signature-verified, dpop.stale-nonce, dpop.token-sender-constrained, dpop.token-type-dpop, dpop.typ-header, dpop.use-dpop-nonce, dpop.wrong-key
- needs access-token hash (ath) input to the signing helper (4): dpop.ath-matches-token, dpop.ath-mismatch, dpop.ath-required, dpop.wrong-key
- needs cnf.jkt capture (JWT payload or introspection) and JWK thumbprint computation (1): dpop.cnf-jkt-binding
- the scenario only checks issuance today (1): dpop.cnf-jkt-binding
- needs SUT nonce-required mode (6): dpop.forged-nonce, dpop.nonce-grace, dpop.nonce-response-header, dpop.nonce-retry, dpop.stale-nonce, dpop.use-dpop-nonce
- needs clock control or a backdated-claim mode (3): dpop.iat-stale, dpop.nonce-grace, dpop.stale-nonce
- needs a nonce claim in the signing helper (1): dpop.nonce-retry
- needs a multi-instance SUT deployment and `request-on-instance` helper (1): dpop.replay-cross-instance
- needs a `sut-restart` helper with a persistent replay store (1): dpop.replay-restart
- needs a second ephemeral key in the signing helper (1): dpop.wrong-key
- ~~needs mTLS client-certificate transport in the runner and a seeded client-mtls (3)~~ **Delivered (RFC 8705 mTLS slice, 2026-11-29):** mtls.cnf-x5t, mtls.resource-cert-must-match, mtls.tls-client-auth-dn
- ~~needs x5t#S256 thumbprint computation (1)~~ **Delivered:** mtls.cnf-x5t
- ~~needs two distinct client certificates (1)~~ **Delivered:** mtls.resource-cert-must-match
- ~~needs a certificate whose Subject DN differs from the registered one (1)~~ **Delivered:** mtls.tls-client-auth-dn

Scenarios with no listed gap (dpop.discovery-alg-values, mtls.discovery-cert-bound, abuse.invalid-client-401) only need the SUT to claim the profile (mtls.discovery-cert-bound has since passed on the Go SUT; see below).

Policy note: rate-limit scenarios (RFC9700-2.5-*-policy) are MAY/local policy, not RFC server requirements.

## Part 3/3 status (v0.5)

Delivered (runner-only, **no SUT interface change**): the `dpop-proof` step helper (`runner/src/dpop.ts`). It signs an ES256 DPoP proof with selectable `htm`, `htu`, `typ`, `iat_offset`, `jti`, `omit` (htm/htu/iat/jti), `ath`/`ath_token`, `nonce` and a named ephemeral `key`, and returns `{proof, jkt}` so a scenario captures `body.proof` and sends it in the `DPoP` header. A replay resends the captured variable byte-for-byte. DPoP is plain HTTP, so the SUT needs nothing new.

Rust reference run (conformance mode, seeded with `examples/seed.yaml`, `OAUTH2_SERVER_PUBLIC_BASE_URL=http://localhost:8080`; binary built from the local rust-oauth2-server checkout, whose DPoP handler is unchanged since before main `2adb1ce`): 7 scenarios pass and are promoted to `stable`: dpop.token-type-dpop (positive control), dpop.jti-required, dpop.jti-replay, dpop.htm-binding, dpop.htu-binding, dpop.typ-header, dpop.iat-stale. Each negative scenario differs from the accepted control proof by exactly one property. No Rust failure, so no reference-deviation and no Rust fix card. Rust is not claimed `pass` for v0.5: 28 scenarios stay draft and CI does not yet run this profile.

Python: its repository has no conformance-mode seed loader (the string only appears in its README and CI), so the profile was not run there.

Still draft (need more than `dpop-proof`): user-bound token flows with `ath` and `wrong-key` (need the proof for the resource request built from a captured token and a `jkt` capture; scenario rewrites are a follow-up), nonce scenarios (SUT nonce-required mode, owner-gated), clock control, step repetition, mTLS transport, `sut-restart` / `request-on-instance`.

## K4 slice (2026-11-21): nonce helper, proof overrides, one promotion

Runner changes (TDD, `pnpm check` 212/212):

- `dpop-nonce-mode` step helper (`runner/src/sut-helpers.ts`, wired in `cli.ts`, declared in `schemas/scenario.schema.json`): POSTs `{"required": bool}` to `/conformance/dpop-nonce` (path overridable, local-path checked), accepts interpolated booleans, and fails closed on non-2xx. It makes the nonce scenarios executable where the SUT advertises that capability.
- `dpop-proof` gains `tamper_signature`, `alg` and `private_jwk` options, each covered by unit tests. The tampered proof stays syntactically valid but cannot verify against its embedded JWK.
- `signature-verified` was rewritten as an executable negative scenario (valid-proof positive control in `dpop.token-type-dpop`, single deliberate difference: signature validity) and promoted to `stable`.

Real runs (local Rust reference at `874be4d`, Python conformance SUT at `e985d48`, both on non-default ports to avoid a local proxy on 8080; reports in the card's scratch evidence):

- Python (fresh SUT per run, not reused): `executed=35 passed=13 failed=0 deferred=22 verdict=pass`. The promoted `dpop.signature-verified` passes, as do the newly executable `dpop.replay-in-memory`, `dpop.use-dpop-nonce` and `dpop.nonce-response-header`. Fixed `jti` values were removed from these drafts so repeated runs against a long-lived SUT do not fail on replay of a previous run's proof.
- Rust: `executed=35 passed=10 failed=2 verdict=fail`. `dpop.signature-verified` passes on the reference. The two failures (`dpop.token-type-dpop`, `dpop.jti-replay`) and the nonce/replay drafts being deferred come from a **pre-existing Rust regression at HEAD**: after #497 (`874be4d`), seeded `client_secret_basic` clients are rejected with `invalid_client`/`Invalid client_secret` (over 1000 occurrences in the SUT log), although the seed applied 10 clients and the same scenarios pass on the pinned older SUT. This is a Rust SUT fix note, not a conformance-scenario defect; those scenarios remain draft and no Rust deviation is silently recorded as a pass.
- `dpop.discovery-alg-values` remains draft: neither SUT advertises `dpop_signing_alg_values_supported`, so there is no honest pass to claim. `dpop.jwk-usable-algorithm` remains draft: Python accepts the private-JWK variant and Rust cannot reach its positive control. The remaining drafts need user-bound token flows, multi-instance/restart/mTLS capabilities or step repetition, none of which this slice adds.

Count after regeneration: Stable 8 / Draft 27 (was 7/28). All 212 runner tests pass and `docs/STATUS.md` was regenerated with `pnpm conformance status --root ..`.

## RFC 8705 mTLS slice (2026-11-29): four scenarios promoted

Count after regeneration: Stable 12 / Draft 23 (8 DPoP + 4 mTLS stable; 27 - 4 draft).

Evidence (one SUT): the contract runner was run against a locally built Go SUT from `ianlintner/go-oauth2-server` PR #48 head `cfe1b3d2d520ac1773110337c439d83a1626d87e` (mTLS listener enabled via `OAUTH2_MTLS_ADDR`/`CERT`/`KEY`/`BASE_URL`, CA from seeded `mtls.client_ca`), profile `sender-constrained`, contract `b7620924068f32c8800cb23c8d47b6c1b2b6c583`, implementation `go-oauth2-server`, with `--sut-config`.

- Before the SUT's RDN-order fix (certificate subject rendered in the wrong order): `executed=35 passed=14 failed=0 deferred=21 verdict=pass`. `mtls.cnf-x5t`, `mtls.resource-cert-must-match` and `mtls.tls-client-auth-dn` deferred on token endpoint `401 invalid_client`; `mtls.discovery-cert-bound` passed.
- After the fix (branch commit 44e4a4f; cert subjects `/O=.../CN=...` rendering as RFC 4514 `CN=...,O=...`): `executed=35 passed=17 failed=0 deferred=18 verdict=pass`.

Promoted to `stable` (all pass):

- `sender-constrained.mtls.cnf-x5t`: exact DER `x5t#S256` thumbprint compared against `cnf` in the access-token JWT.
- `sender-constrained.mtls.discovery-cert-bound`
- `sender-constrained.mtls.resource-cert-must-match`: positive control plus wrong-certificate 401.
- `sender-constrained.mtls.tls-client-auth-dn`: positive control plus wrong-DN 401.

Fixture mechanism: `examples/mtls/generate.py` generates the client certificates reproducibly. Only the public CA certificate is seeded into the SUT; no private keys are committed. The runner receives the generated material through `--sut-config`.

Caveats:

- Only one SUT (Go, PR #48) was exercised. The Rust reference and Python ports have not been run with an mTLS listener, so there is no second-SUT result and no cross-SUT RFC 8705 conformance claim.
- Go PR #48 is not merged; owner review and merge are pending.
- Opaque access tokens would need introspection for the `cnf-x5t` check; the Go run used JWT access tokens.
- No mTLS runner/fixture gaps remain for these four. All other drafts are unchanged (23 draft: remaining DPoP and abuse scenarios and their listed gaps).

## C-V1-PROMOTE-A/2 slice (2026-12-18): dual-SUT promotion gate

Live SUTs (read-only clones): `ianlintner/rust-oauth2-server` origin/main `a343197e40e558286f64c81da0513bae9fea21a9` and `ianlintner/python-oauth2-server` origin/main `b3f95b4f3cd0d9f29322626bdbc62bfc0ebaa937`. Each was started in conformance mode from the workflow recipes (Rust: `cargo build --locked`, then `OAUTH2_CONFORMANCE_MODE=1 OAUTH2_CONFORMANCE_SEED=<repo>/examples/seed.yaml OAUTH2_DATABASE_URL=sqlite::memory: OAUTH2_JWT_SECRET=... OAUTH2_SERVER_PORT=8080` plus mTLS fixtures; Python: `uv sync --locked`, then `OAUTH2_CONFORMANCE_MODE=1 OAUTH2_CONFORMANCE_SEED=<repo>/examples/seed.yaml OAUTH2_JWT_SECRET=...` plus mTLS fixtures). The runner command on both was:

`cd runner && pnpm conformance run --base-url http://localhost:8080 --scenarios ../scenarios --requirements ../requirements --profile sender-constrained --implementation <port> --contract 2b8795d93f13ec9ffd29c2d4954811a6ef3bbc01 --sut-config <generated mtls-fixtures>/sut-config.yaml --report <scratch>/<port>-final.json`

Results, final commit state: Python `executed=35 passed=24 failed=0 deferred=11 verdict=pass`; Rust `executed=35 passed=21 failed=0 deferred=14 verdict=pass`. Baseline before the rewrites: Python `16 pass / 0 fail / 19 deferred`; 9/22 MUST stable.

Promoted to stable (pass on both SUTs): `abuse.invalid-client-401` (401 invalid_client with `access_token: {$absent: true}`), `dpop.replay-in-memory` (byte-identical proof replay rejected), `dpop.discovery-alg-values` (non-empty `dpop_signing_alg_values_supported`).

Rewritten but NOT promoted (assertions were strengthened, never weakened): all seven remaining DPoP drafts now sign their proofs via `dpop-proof`, including `ath_token: '{{at}}'` resource proofs and distinct keys. `cnf-jkt-binding` now captures `body.jkt` and asserts introspection `cnf.jkt == {{expected_jkt}}` using a fresh proof for the same key; it passes live on both SUTs but stays draft because `runner/test/dpop-cli-matrix.test.ts` pins the file to `status: draft` and the slice allowlist forbids editing that test. `htu-query-ignored` likewise passes live on both but is pinned draft by the same test. Promoting either requires a follow-up card that updates that matrix guard outside this slice's allowlist.

Blockers to the 17/22 MUST target (no assertion was weakened):

- Rust origin/main has no DPoP authentication scheme at `/oauth/userinfo`: `Authorization: DPoP <token>` returns `401 invalid_token / Missing access token`, while `Authorization: Bearer <token>` succeeds with or without any DPoP proof. Therefore the positive controls in `ath-required`, `ath-matches-token`, `ath-mismatch`, `wrong-key` and `token-sender-constrained` cannot pass there (they pass on Python). A Rust port fix is required.
- Both Rust and Python report `token_type: Bearer` for DPoP-bound tokens at introspection (documented parity quirk), so `introspection-token-type` stays draft with an accurate note.
- Python origin/main accepts a DPoP JWK carrying a private `d` member, so `jwk-usable-algorithm` stays draft. Its symmetric-alg step now uses `tamper: hs256_with_pub` (real HMAC-SHA256 signature over the advertised public key bytes), isolating algorithm rejection from signature verification.
- The remaining five nonce-related MUSTs are Slice 3 scope and were untouched.

Verification after this slice: `pnpm check` (typecheck + ESLint + 561 unit tests) passes, `pnpm conformance validate-schemas --root ..`, `pnpm conformance validate --scenarios ../scenarios --requirements ../requirements --profiles ../profiles`, `pnpm conformance status --root .. --check` and `pnpm conformance coverage ... --profile sender-constrained --must-only` all exit 0. MUST-only coverage is 10/22 (45.5%); STATUS.md regenerated via `pnpm conformance status --root ..`.

## C-V1-PROMOTE-A/3 slice (2026-12-18): nonce rewrites, dpop_jkt / mTLS aliases

Live SUTs (read-only clones, conformance mode, `examples/seed.yaml` from this repo): Rust `origin/main` `a343197e40e558286f64c81da0513bae9fea21a9` (`cargo build --locked --release`; `OAUTH2_CONFORMANCE_MODE=1`, `OAUTH2_CONFORMANCE_SEED=examples/seed.yaml`, `OAUTH2_DATABASE_URL=sqlite::memory:`, `OAUTH2_SERVER_PUBLIC_BASE_URL=http://localhost:8080`), Python `origin/main` `b3f95b4f3cd0d9f29322626bdbc62bfc0ebaa937` (`uv sync --locked`; `OAUTH2_CONFORMANCE_MODE=1`, `OAUTH2_CONFORMANCE_SEED=examples/seed.yaml`, `OAUTH2_PUBLIC_URL=http://localhost:8080`, `OAUTH2_MTLS_ENDPOINT_BASE_URL=http://localhost:8080`, `OAUTH2_SERVER_TRUST_PROXY_HEADERS=true`). Runner command (contract `650d1d77bfd6866ab2e0a913c34aeda85b09f3a4`):

`cd runner && pnpm conformance run --base-url http://localhost:8080 --scenarios ../scenarios --requirements ../requirements --profile sender-constrained --implementation <port> --contract 650d1d77bfd6866ab2e0a913c34aeda85b09f3a4 --report <scratch>/<port>.json`

Results: Rust `executed=37 passed=20 failed=3 deferred=14`; Python (fresh SUT, excluding stale-nonce so its clock advance cannot corrupt later proofs) `executed=36 passed=23 failed=3 deferred=10`. The three stable-scenario FAILs on each side are the pre-existing `mtls.resource-cert-must-match` / `mtls.tls-client-auth-dn` runs without a TLS listener / `--sut-config` (both passed on the Go SUT in the earlier slice), plus a Python-only ordering artifact for `token-type-dpop` when stale-nonce advances the SUT clock. Both SUTs' `/.well-known/oauth-authorization-server` include `mtls_endpoint_aliases.token_endpoint` (Rust mirrors issuer URLs; Python aliases under `OAUTH2_MTLS_ENDPOINT_BASE_URL`), so `mtls.endpoint-aliases-metadata` was promoted to `stable`.

Scenario changes: `dpop.use-dpop-nonce` and `dpop.nonce-response-header` now assert `access_token: {$absent: true}` on the `use_dpop_nonce` step and are `stable` (pass on both SUTs). `dpop.nonce-retry` and `dpop.forged-nonce` were rewritten to executable `dpop-nonce-mode` + `dpop-proof` steps with explicit `nonce-off` teardown.

Promotions deferred despite passing/failing live:
- `dpop.nonce-retry` passes on both SUTs but stays `draft`: `runner/test/dpop-cli-matrix.test.ts` pins `nonce-retry.yaml` to `status: draft` and that file is explicitly outside this slice's allowlist. Promoting it requires a follow-up card that updates that guard.
- `dpop.forged-nonce` fails on BOTH SUTs with the card's literal `forged-not-issued-by-as-0000`: Rust answers `invalid_dpop_proof / DPoP nonce has incorrect length` (nonce must be base64url of 16 raw bytes), Python likewise returns `invalid_dpop_proof` with no DPoP-Nonce header. It stays `draft`; no assertion was weakened to force a pass.
- `dpop.stale-nonce` was rewritten with `advance-clock`, stays `draft`: Rust has no `/conformance/clock`, and a fresh Python SUT defers the post-advance `use_dpop_nonce` assertion (no fresh header).
- `dpop.authorize-dpop-jkt` (new, `SHOULD`, draft): Python implements `dpop_jkt` at authorize, Rust origin/main does not bind it; the matching-key positive control fails there (400). Rust port work is required.
- `mtls.endpoint-aliases-metadata` (new, `SHOULD`) is `stable` after the dual-SUT metadata check above.

Coverage (honest): `--profile sender-constrained --must-only` is **12/22 (54.5%)** with stable scenarios only, up from 10/22 (45.5%), but the card's expected `21/22 (95.5%)` / `--min 90` exit 0 is NOT achieved. The 10 provisional MUSTs are the seven pre-existing port gaps (ath/introspection/wrong-key/htu-query/cnf-jkt) plus nonce-retry, forged-nonce and stale-nonce above. The coverage runner (`runner/src/coverage.ts`) counts only `stable` scenarios and has no draft-inclusive mode; no coverage/status logic was changed (outside the allowlist) and no level was weakened. Verification: `pnpm check` passes (typecheck + ESLint + all unit tests), `validate-schemas`, `validate`, `status --check` pass; `coverage --min 90` exits 1 at 54.5%; `docs/STATUS.md` regenerated with `pnpm conformance status --root ..`.

## C-V1-PROMOTE-A/7 slice (2026-12-22): sender-constrained catch-up

Fresh dual-SUT gate on current `origin/main`: Rust `ianlintner/rust-oauth2-server@d63ffc64d50947c6db1eb40d4425ec67d7419f8f` (`cargo build --locked`), Python `ianlintner/python-oauth2-server@a794e7e179930075ae02d38cebadcb5e81293507` (`uv sync --locked`). Both were started in conformance mode with this repo's `examples/seed.yaml` (`OAUTH2_CONFORMANCE_SEED`) and generated mTLS fixtures (`/usr/bin/python3 examples/mtls/generate.py --out <scratch>/mtls-fixtures --seed examples/seed.yaml --base-url https://127.0.0.1:8443`); Rust also got `OAUTH2_CONFORMANCE_MTLS_*`, `OAUTH2_SERVER_PUBLIC_BASE_URL=http://localhost:8080`, `OAUTH2_DATABASE_URL=sqlite::memory:`, and Python got `OAUTH2_PUBLIC_URL`, `OAUTH2_MTLS_ENDPOINT_BASE_URL`, `OAUTH2_SERVER_TRUST_PROXY_HEADERS=true`. Runner (from `runner/`, contract pinned at `2b8795d93f13ec9ffd29c2d4954811a6ef3bbc01`):

`pnpm conformance run --base-url http://localhost:8080 --scenarios ../scenarios --requirements ../requirements --profile sender-constrained --implementation <rust|python> --contract 2b8795d93f13ec9ffd29c2d4954811a6ef3bbc01 --sut-config <scratch>/mtls-fixtures/sut-config.yaml --report <scratch>/<port>.json`

Results: Rust `executed=37 passed=23 failed=0 deferred=14 verdict=pass`. Python on a fresh SUT with `stale-nonce.yaml` excluded from a scratch scenario copy (its `advance-clock` corrupts later proofs on a reused SUT): `executed=36 passed=26 failed=0 deferred=10 verdict=pass`. A Python run including stale-nonce on a fresh SUT showed 22 pass / 2 fail / 13 defer; the two FAILs (`token-type-dpop`, `use-dpop-nonce`) are the documented clock-ordering artifact, absent after the exclusion. Zero regression in previously stable scenarios.

| scenario | Rust | Python | status |
|---|---|---|---|
| dpop.htu-query-ignored | PASS | PASS | promoted to stable |
| dpop.cnf-jkt-binding | PASS | PASS | promoted to stable |
| dpop.nonce-retry | PASS | PASS | promoted to stable |
| dpop.forged-nonce | deferred: `invalid_dpop_proof` / no DPoP-Nonce | deferred: `invalid_dpop_proof` / no DPoP-Nonce | draft (R-12) |

Forged nonce: the malformed literal `forged-not-issued-by-as-0000` was replaced with the well-formed base64url value `AAECAwQFBgcICQoLDA0ODw` (16 raw bytes, 22 unpadded chars) that the AS did not issue. A direct probe with `dpop-nonce-mode required=true` on both ports returned `400 {"error":"invalid_dpop_proof","error_description":"DPoP nonce has incorrect length"}` with no `DPoP-Nonce` header, so `use_dpop_nonce` cannot be claimed; status stays draft and no assertion was weakened. Both ports' nonce issuers actually encode an 8-byte bucket + 16-byte HMAC tag (32 base64url chars), so a 16-byte value is rejected before tag verification; a 24-byte wrong-tag value is rejected by Python as `invalid_dpop_proof / DPoP nonce signature mismatch`. The port-side fix belongs to epic R-12.

Guards: `runner/test/dpop-cli-matrix.test.ts` now expects `stable` for `rfc9449.htu-query`, `rfc9449.cnf-jkt`, `rfc9449.nonce-retry` and keeps all others pinned to `draft`; `runner/test/sender-constrained-semantics.test.ts` independently pins the same stable list, so its `VALIDATED_STABLE` and non-promoted nonce list were updated minimally (delta is 5 lines). Both files are on the card's final allowlist.

MUST-only coverage after regeneration: **15/22 (68.2%)**, up from 12/22 (54.5%); the 90% target is not reached. Remaining blockers: Rust has no DPoP auth scheme at `/oauth/userinfo` (ath-required, ath-matches-token, ath-mismatch, wrong-key, token-sender-constrained positive controls); Rust and Python both report `token_type: Bearer` at introspection; `dpop.stale-nonce` needs a compatible `test-clock` (Rust answers 404 to `/conformance/clock`, Python does not return a fresh header after the advance); forged-nonce needs the R-12 port fix. Verification: `pnpm install --frozen-lockfile`, `pnpm check` (574/574 unit tests), `validate-schemas`, `validate`, `status --check` and `coverage --must-only` all exit 0; `docs/STATUS.md` regenerated via `pnpm conformance status --root ..`. CI ratchet was not changed.
