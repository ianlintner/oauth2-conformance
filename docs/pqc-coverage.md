# Post-quantum (`pqc`) coverage — C-PQ validation record

Scenarios validated in this record live in `scenarios/pqc/{client,default,jwks,metadata,registration,verify}/` (12 scenarios: **0 `stable`**, 12 `draft`). Requirements live in `requirements/rfc9964-ml-dsa.yaml`; the profile manifests are `profiles/pqc.yaml` and (for the `PQ-DEFAULT-local-policy-server-created` SHOULD under the owner's Branch B choice) `profiles/hardening.yaml`. Harness fixtures are `examples/seed-pqc.yaml` (general runs) and `examples/seed-pqc-default.yaml` (the separate `pq-default` probe, contract §7.16). This is the contract-side validation record; it does **not** claim that any port implements or claims the profile. Profile-wide totals come from the generated [`docs/STATUS.md`](STATUS.md).

## Pinned references and commands

| Item | SHA / value |
|---|---|
| Contract (this repository, base head before this change) | `ff4560d75105f96baafccb56815cf9991c210619` (`origin/main` = `github/main`, C-PQ/4 merge) |
| Rust reference | `271099d2454626c3be0c88666d3dbc0e0a934b38` (`HEAD` of `ianlintner/rust-oauth2-server` fetched for this record) |
| Rust build | `cargo build --bin rust_oauth2_server` in a throwaway clone under `$TMPDIR/cp5-rust`, with `CARGO_TARGET_DIR` inside it; **exit 0** (`Finished dev profile`) |
| Rust startup (conformance mode) | `OAUTH2_CONFORMANCE_MODE=1 OAUTH2_ENV=test OAUTH2_DATABASE_URL=sqlite::memory: OAUTH2_JWT_SECRET=<32+ byte test secret>`; `GET /conformance/capabilities` → `{"capabilities":["dpop-nonce-mode","storage-fault"],"interface_version":2}` — **no `alg-agility`, no `key-rotation`, no `pq-default`**, DCR disabled |
| Runner `--sut-config` (general run) | `algAgility: {}` |
| Runner `--sut-config` (`pq-default` probe) | `algAgility: {}` + `pqDefault: {}` |

The checked-in PQ seeds cannot be parsed by this Rust SHA: `OAUTH2_CONFORMANCE_SEED=examples/seed-pqc.yaml` and `=examples/seed-pqc-default.yaml` both exit with `seed schema violation: unknown field \`id_token_signed_response_alg\`, expected one of \`client_id\`, \`name\`, \`client_secret\`, \`token_endpoint_auth_method\`, \`public\`, \`redirect_uris\`, \`scopes\`, \`grant_types\`, \`jwks\``. To exercise the scenario bodies anyway, two trimmed scratch seeds removed only the unsupported client `id_token_signed_response_alg` fields and the PQ `signingKeys`; the trimmed issuer was set to the listening base URL (`http://localhost:18093`) for the provenance-checked `pq-default` probe. No contract file was changed to make the reference start. The trim is *not* a pass: it makes the SUT a classical-only server, which is precisely what these drafts must detect.

| Command (from `runner/`, scratch report/log paths) | Exit | Result |
|---|---|---|
| `pnpm conformance run --base-url http://127.0.0.1:18092 --scenarios ../scenarios/pqc --requirements ../requirements --profile pqc --implementation rust-oauth2-server --sut-config <scratch>/sut-pqc.yaml --report <scratch>/pqc-rust.json` | **1** | 12 executed, **0 pass, 0 fail, 12 deferred** (`verdict=fail`). Draft deferrals do not themselves fail a run: `runner/src/runner.ts` requires at least one `stable` execution for `verdict=pass`, and this run had none (`failed=0`, `stableExecuted=0`) |
| `pnpm conformance run --base-url http://localhost:18093 --scenarios ../scenarios/pqc/default --requirements ../requirements --only PQ-DEFAULT-local-policy-server-created --implementation rust-oauth2-server --sut-config <scratch>/sut-pqc-default.yaml --report <scratch>/pq-default-rust-2.json` (seed-pqc-default shape, trimmed as above, issuer exactly the base URL) | **1** | 1 executed, **0 pass, 0 fail, 1 deferred**: `check-alg-jwks: pq-default requires ML-DSA-65 to be advertised in id_token_signing_alg_values_supported (and introspection_signing_alg_values_supported when present)` — the probe detects the missing server-created PQ default instead of passing vacuously |
| Same `--only` probe against base URL `http://127.0.0.1:18092` (seed issuer `http://localhost:8080`, i.e. a different SUT directory) | **1** | 1 deferred: `metadata issuer does not exactly match the SUT base URL` (§7.16 provenance check, C-PQ/2 review fix) |

All three runs exit 1 because `stableExecuted=0`, not because draft deferrals alone fail a run: `runner/src/runner.ts:344` sets `verdict = failed === 0 && stableExecuted > 0`. A draft deferral in an otherwise passing run with stable executions does not change the verdict.

### Runner regression coverage for the two new fixtures

The Rust reference cannot exercise an ML-DSA pass path, so this change adds `runner/test/pqc-default-scenarios.test.ts`, which loads the **checked-in YAML files** (not copies) and runs them through the real runner against compliant fake SUT HTTP responses:

- `pq-default-server-created.yaml` passes when discovery/JWKS are HTTP captures of a server-created ML-DSA-65 AKP key and the harness supplies `algAgility: {}` + `pqDefault: {}`. The same fixture defers both without `pqDefault` (fails closed) and with classical-only metadata (no ML-DSA-65 advertised) — proving the assertion is not vacuous.
- `encoded-token-budget.yaml` passes against a real ML-DSA-65-signed ID token: the test asserts the raw signature is 3309 bytes and its base64url segment 4412 chars, and that truncating the decoded signature by 16 bytes makes this fixture defer with `bad ML-DSA signature length: got 3293 bytes, expected 3309`. The scenario's `verify-jws` check is on the signature length and key; it does not measure a whole-token byte budget and asserts no ceiling, per the local policy. The fixture also asserts the ID token payload is bound to the exchange (issuer from discovery, `aud: client-mldsa65`, nonce from the authorization request) and that the redirect stays on the registered client callback. The fake SUT validates login credentials/session cookie, all authorization parameters including PKCE challenge, the Basic token-endpoint credentials and the token form (code, verifier, redirect URI); negative cases cover whitespace- or `=`-padded compact serialization, a mismatched issuer/audience/nonce, an empty payload, a wrong callback and an empty code — each defers instead of passing.
- `runner/src/verify-jws.ts` rejects any noncanonical compact serialization before decoding (whitespace, `=` padding, non-base64url characters) rather than `trim()`-ing the token, so the 4412-character signature check applies to the exact representation returned by the SUT; unit tests in `runner/test/verify-jws.test.ts` cover all three segments and keep a canonical token passing (no whole-token ceiling).

These are runner-side fixture-behaviour tests, not port results: the checked-in scenarios remain `draft`, and the honest Rust results above are unchanged.

## Scenario inventory

Observations are from the pinned Rust run above. A scenario is promoted to `stable` only on a Rust pass that isolates the asserted behaviour; a real capability-independent behaviour contradiction becomes `reference-deviation`; a scenario blocked by an unimplemented seed/capability stays `draft`. **No scenario was promoted, and no requirement level or assertion was weakened.** All 12 stay `draft`.

| Requirement (level) | Scenario | Rust result at `271099d` | Status now |
|---|---|---|---|
| `PQ-JWKS-akp-key-shape` (MUST) | `jwks.akp-key-shape` | DEFER — no `kty: AKP` key (JWKS has RSA x1); `check-alg-jwks` finds no keyed JWK for the seeded ML-DSA-65/87 | draft |
| `PQ-METADATA-ml-dsa-advertised-issuable` (MUST) | `metadata.ml-dsa-advertised-issuable` | DEFER — Discovery advertises only `["HS256"]`: no RS256/ML-DSA, and `HS256` is forbidden beside asymmetric algs | draft |
| `PQ-JWKS-akp-pub-matches-sig` (MUST) | `jwks.akp-pub-matches-sig` | DEFER — token is HS256 with no `kid`; `verify-jws` refuses symmetric algs from a public JWKS | draft |
| `PQ-JWKS-akp-pub-matches-sig` (MUST) | `verify.akp-kty-mismatch-rejected` | DEFER — positive-control token request is 401 (seeded `private_key_jwt` client not usable), so the 401 rejection is not isolatable | draft |
| `PQ-CLIENT-id-token-signed-response-alg-ml-dsa` (MUST) | `client.id-token-mldsa65` | DEFER — Discovery lacks ML-DSA-65; token is HS256 | draft |
| `PQ-CLIENT-id-token-signed-response-alg-ml-dsa` (MUST) | `client.id-token-mldsa87` | DEFER — Discovery lacks ML-DSA-87; token is HS256 | draft |
| `PQ-FALLBACK-classical-published-and-selectable` (SHOULD) | `client.classical-pin-es384` | DEFER — Discovery lacks ES384/ML-DSA-65; token is HS256 | draft |
| `PQ-CLIENT-id-token-signed-response-alg-ml-dsa` (MUST) | `registration.existing-client-unchanged` | DEFER — Discovery lacks ML-DSA-65; no ML-DSA-signed token/kid to compare before and after rotation | draft |
| `PQ-CLIENT-id-token-signed-response-alg-ml-dsa` (MUST) | `registration.dcr-mldsa` | DEFER — `/connect/register` is 403 `access_denied` (DCR disabled); no 201 echo or 400 `invalid_client_metadata` | draft |
| `PQ-FALLBACK-classical-published-and-selectable` (SHOULD) | `jwks.classical-fallback-published` | DEFER — no AKP key, and no asymmetric alg advertised (`["HS256"]`) | draft |
| `PQ-DEFAULT-local-policy-server-created` (SHOULD) | `pqc/default/pq-default-server-created` | DEFER — separate `--only` probe on a PQ-default-shaped seed: ML-DSA-65 not advertised (see table above) | draft |
| `PQ-SIZE-encoded-token-budget` (SHOULD) | `pqc/default/encoded-token-budget` | DEFER — Discovery lacks ML-DSA-65; token is HS256, so the 3309-byte/4412-char Table 1 check is not exercised | draft |

## Reference gap (R4) and gap owners

The Rust reference at `271099d` is HS256/RS256 only: `Algorithm { HS256, RS256 }` in `crates/oauth2-core/src/models/key_set.rs`, whose `FromStr` rejects every other value; Discovery emits `["HS256"]` for the trimmed seed (`id_token_alg` in `crates/oauth2-actix/src/handlers/wellknown.rs`). Consequently every ML-DSA key shape, signature length, per-client alg, default and DCR assertion is unimplementable on this reference, exactly as `C-ALG` recorded for `alg-agility` (`docs/signing-alg-agility-coverage.md`). No RFC level is attributed to an algorithm choice: RFC 9964 registers `ML-DSA-44/65/87` as Optional.

| Gap | Scenario(s) affected | Owner |
|---|---|---|
| No ML-DSA signing keys / `AKP` JWKS in the reference (`key_set.rs` HS256/RS256 only) | `jwks.akp-key-shape`, `jwks.akp-pub-matches-sig`, `verify.akp-kty-mismatch-rejected`, `metadata.ml-dsa-advertised-issuable` | **R-PQ** (T-PQ/G-PQ must implement the same surface before claiming the profile) |
| No per-client `id_token_signed_response_alg` and no ML-DSA issuance; seed parser is `deny_unknown_fields` | `client.id-token-mldsa65`, `client.id-token-mldsa87`, `client.classical-pin-es384`, `registration.existing-client-unchanged`, `encoded-token-budget` | **R-PQ** (T-PQ/G-PQ likewise) |
| No `pq-default` capability: server-created keysets stay classical when no ML-DSA key is seeded | `pq-default-server-created` | **R-PQ** (T-PQ/G-PQ likewise) |
| DCR disabled in conformance mode; no ML-DSA registration support | `registration.dcr-mldsa` | **R-PQ** (T-PQ/G-PQ likewise) |
| Classical fallback (`ES384`/RSA ≥3072) not published alongside a PQ key | `jwks.classical-fallback-published` | **R-PQ** (T-PQ/G-PQ likewise) |
| TLS hybrid key exchange `X25519MLKEM768` is documented, not tested; contract has no TLS requirement | none (documentation only, `docs/standards-map.md`) | **G-PQ** (deployment guidance; no scenario) |

## Coverage gate

`pnpm conformance coverage --scenarios ../scenarios --requirements ../requirements --profiles ../profiles --profile pqc` reports **0/7 requirements covered (0%)** (exit 0); [`docs/STATUS.md`](STATUS.md) records **0 stable / 12 draft** scenarios and **0/4 (0%) MUST/MUST NOT with a stable scenario**. The `hardening` profile, which includes the PQ-default SHOULD under Branch B, reports **17/36 (47.2%)** with `--min 45` (exit 0). No level was weakened to inflate coverage and **no `--min` floor was added for `pqc`** (a floor at or below the honest measured zero would be vacuous); `.github/workflows/` was not touched. The 90% MUST target is not attainable without R-PQ port work recorded above.

## Forward note

Promotion requires a reference that advertises the used capability, loads the corresponding PQ seed, and passes each scenario with the rejection reason isolated (in particular, the `client-assertion` negative needs a runner-held private key the SUT actually trusts). T-PQ and G-PQ are not references but must implement the same surface before claiming `pqc`. The `PQ-SIZE-encoded-token-budget` note in [`docs/standards-map.md`](standards-map.md) records that ML-DSA-44 is the header-constrained opt-in and that the contract imposes no fixed byte limit; no scenario turns that policy into a byte ceiling.
