# Signing-algorithm agility coverage (optional `alg-agility` profile, C-ALG)

Scenarios validated in this record live in `scenarios/alg-agility/{client,jwks,key,metadata,registration,rotation,verify}/` (12 scenarios: 0 `stable`, 4 `reference-deviation`, 8 `draft`). Requirements live in `requirements/signing-alg-agility.yaml`; the profile manifest is `profiles/alg-agility.yaml`; the harness seed fixture is `examples/seed-alg-agility.yaml`. This is the contract-side validation record; it does not claim that any port implements or claims the profile. Profile-wide totals come from the generated [`docs/STATUS.md`](STATUS.md).

## Pinned references and commands

| Item | SHA / value |
|---|---|
| Contract (this repository, branch head before this change) | `d8c57f66d6a523d85bb27691cc0f87d9c8c840b9` (`main`, C-ALG/5 merge) |
| Rust reference | `024a2f959547f7a223c1b2c4ea15ff8d6389778c` (`origin/main`, full SHA) |
| Rust build | `cargo build --bin rust_oauth2_server` in a throwaway clone created with `D=$(mktemp -d "$TMPDIR/ralg-XXXX")`, with `CARGO_TARGET_DIR` inside `$D`; the primary checkout was never built in |
| Rust startup | Conformance mode, `OAUTH2_CONFORMANCE_MODE=1`, `OAUTH2_ENV=test`, `OAUTH2_DATABASE_URL=sqlite::memory:`, `OAUTH2_SERVER_PORT=18083`, `OAUTH2_SERVER_PUBLIC_BASE_URL=http://127.0.0.1:18083`, test-only `OAUTH2_JWT_SECRET`, seed `examples/seed.yaml` |
| Rust capabilities at that SHA | `GET /conformance/capabilities` → `{"capabilities":["dpop-nonce-mode"],"interface_version":2}` — no `alg-agility`, no `key-rotation`, DCR disabled |

The checked-in `examples/seed.yaml` carries fields introduced after this Rust SHA (`tls_client_auth_subject_dn`, `tls_client_certificate_bound_access_tokens` on a client, root `mtls`/`protected_resources`, `acr_levels` on a user, and the `client-mtls` fixture). A trimmed copy of the core seed was written under `$D` with those fields and the `client-mtls` fixture removed, before starting the server; this is the same trimming documented in [`docs/hardening-coverage.md`](hardening-coverage.md). No contract file was changed to make the reference start.

| Command (from `runner/`) | Exit code | Result |
|---|---|---|
| `pnpm conformance run --base-url http://127.0.0.1:18083 --scenarios ../scenarios/alg-agility --profile alg-agility --implementation rust-oauth2-server --sut-config "$D/sut-alg.yaml" --report "$D/alg-rust.json"` (`sut-alg.yaml`: `algAgility: {}`) | **1** | 12 executed, **0 pass, 0 fail, 12 deferred** (`verdict=fail`; the runner exits 1 when any scenario defers) |
| Same command without `--sut-config` (`--report "$D/alg-rust-no-config.json"`) | **1** | 12 executed, 0 pass, 0 fail, 12 deferred — identical outcomes; the `algAgility: {}` config alone cannot pass a scenario |
| Rust started with `OAUTH2_CONFORMANCE_SEED=examples/seed-alg-agility.yaml` | **1** | Refuses to start: `seed schema violation: unknown field \`id_token_signed_response_alg\`, expected one of \`client_id\`, \`name\`, \`client_secret\`, \`token_endpoint_auth_method\`, \`public\`, \`redirect_uris\`, \`scopes\`, \`grant_types\`, \`jwks\`` |

The first seed refusal is a parser-level rejection: Rust's `SeedClient` is `deny_unknown_fields` and `signingKeys[].alg` accepts only `HS256`/`RS256` (`KeyAlgorithm`). Consequently no scenario that depends on `client-es384`, `client-ps256` or a multi-alg JWKS can execute against this reference.

### Why no scenario was promoted to `stable`

`verify.alg-kty-mismatch-rejected` returned 401 `invalid_client` on the pinned Rust server, but that result does **not** demonstrate alg/kty validation. The runner's `client-assertion` helper calls `loadRsaSigningKey`, which creates a fresh RSA key pair via `generateKeyPairSync` for each run; the only key the server registered for `client-jwt` is the fixed EC P-256 key in `examples/seed.yaml`, and the runner never holds its private half. Any server that verifies the assertion signature rejects this token regardless of whether it checks `alg` against the JWK `kty`. The previously cited control, `hardening.jwt-bcp.header-key-injection`, is not a positive control: it also expects 401 from a throwaway key, and its own note records the same ambiguity. No scenario in this repository authenticates `client-jwt` successfully (all such scenarios expect 401). The scenario therefore stays `draft`; promotion requires a run where the server's registered key is actually used (for example an RSA JWK registered for the client with an `ES256` header, or a seeded key whose private half the runner holds) together with a 200 assertion positive control showing the alg/kty mismatch is the rejection reason. An earlier promotion to `stable` in this branch was withdrawn for this reason; no requirement level or assertion was weakened.

## Scenario inventory

Observations are from the pinned Rust run above. A scenario is promoted to `stable` only on a Rust pass that isolates the asserted behaviour; a real behaviour contradiction becomes `reference-deviation`; a scenario blocked by an unimplemented seed/capability stays `draft`. No requirement level or assertion was weakened to obtain a pass.

| Requirement (level) | Scenario | Rust | Status now |
|---|---|---|---|
| `ALG-VERIFY-alg-kty-mismatch-rejected` (MUST) | `verify.alg-kty-mismatch-rejected` | 401, but caused by an untrusted throwaway key — not isolatable (see above) | draft |
| `ALG-JWKS-alg-matches-kty` (MUST) | `jwks.alg-matches-kty` | DEFER — `no asymmetric signing algs were advertised` (Discovery lists only HS256; no RS256) | **reference-deviation** |
| `ALG-JWKS-key-per-advertised-alg` (SHOULD) | `jwks.key-per-advertised-alg` | DEFER — same advertisement gap; only one RSA 2048 JWK published | **reference-deviation** |
| `ALG-JWKS-classical-fallback-published` (SHOULD) | `jwks.classical-fallback-published` | DEFER — no EC/OKP key; no keyed JWK can sign with ES384 | **reference-deviation** |
| `ALG-KEY-rsa-3072-new-keys` (MUST) | `key.rsa-3072-new-keys` | DEFER — generated RSA modulus is 2048 bits, below the local 3072-bit floor | **reference-deviation** |
| `ALG-METADATA-advertised-algs-issuable` (MUST) | `metadata.advertised-algs-issuable` | DEFER — `client-es384` absent (401 at authorize); metadata itself advertises only HS256 | draft |
| `ALG-CLIENT-id-token-signed-response-alg` (MUST) | `client.id-token-signed-response-alg` | DEFER — `client-es384` absent (401) | draft |
| `ALG-CLIENT-id-token-signed-response-alg` (MUST) | `client.id-token-ps256-signed-response-alg` | DEFER — `client-ps256` absent (401) | draft |
| `ALG-CLIENT-introspection-signed-response-alg` (MUST) | `client.introspection-signed-response-alg` | DEFER — `client-ps256` absent (401) | draft |
| `ALG-REG-existing-client-alg-stable` (MUST) | `registration.existing-client-alg-stable` | DEFER — `client-es384` absent (401) and no `key-rotation` capability | draft |
| `ALG-REG-unsupported-alg-rejected` (SHOULD) | `registration.unsupported-alg-rejected` | DEFER — `/connect/register` is 403 `access_denied` (`Dynamic client registration is disabled`) | draft |
| `ALG-ROTATION-per-alg-independent` (SHOULD) | `rotation.per-alg-independent` | DEFER — seeded clients absent (401) and no `key-rotation` capability | draft |

## Deviations owned by R-ALG / T-ALG / G-ALG

These four scenarios are contract-correct and fail on the reference for observable, capability-independent reasons, so they are recorded as deviations. Each has the pinned SHA and the exact gap in its `note:`. All four are helper-level deferrals (the scenario's own precondition check cannot be satisfied on the reference), not assertion failures; `reference-deviation` is used because the gap is a real port behaviour contradiction visible in Discovery/JWKS/key generation, not an unimplemented harness seed or capability.

| Requirement | Rust behaviour at `024a2f9` | Owner |
|---|---|---|
| `ALG-JWKS-alg-matches-kty` | Discovery's `id_token_signing_alg_values_supported` is `["HS256"]`: no asymmetric alg is advertised, contrary to OIDC Discovery §3 (RS256 MUST be included) and this profile's MUST. The single published JWK is otherwise self-consistent (`alg: RS256`, `kty: RSA`). | **R-ALG** (port fix; T-ALG/G-ALG must meet the same requirement before claiming the optional profile) |
| `ALG-JWKS-key-per-advertised-alg` | Only one RSA 2048 key is published; no per-alg keyed JWK set exists. | **R-ALG** |
| `ALG-JWKS-classical-fallback-published` | No EC/OKP key is published; the local classical fallback (ES384 or RSA ≥3072) is absent. | **R-ALG** |
| `ALG-KEY-rsa-3072-new-keys` | Newly generated RSA signing key is 2048 bits, below this optional profile's local MUST of 3072 bits. The RFC 8725 §3.2 2048-bit floor is unchanged and untouched. | **R-ALG** |

The eight drafts are capability/seed gaps, not deviations: Rust rejects `examples/seed-alg-agility.yaml` at seed parse time, does not advertise `alg-agility` or `key-rotation`, and disables DCR in conformance mode. The `verify.alg-kty-mismatch-rejected` draft additionally needs a runner key that the SUT actually trusts so the mismatch, not an untrusted signature, is the rejection reason. They become promotable when R-ALG implements the seed fields and capabilities, the harness can hold a registered private key, and a new reference run passes them; T-ALG and G-ALG are not references but must implement the same surface before claiming the optional profile.

## Coverage gate

`pnpm conformance coverage --scenarios ../scenarios --requirements ../requirements --profiles ../profiles --profile alg-agility` reports **0/11 requirements covered (0%)**; MUST/MUST NOT coverage is **0/7 (0%)** in [`docs/STATUS.md`](STATUS.md). The scenario split is **0 stable / 4 `reference-deviation` / 8 draft**. No requirement level was weakened to inflate coverage; no CI floor is added, because the measured stable coverage is 0 and an honest floor at or below it would be vacuous (`--min 0`). The 90% MUST target is not attainable without the R-ALG port work recorded above. This lane also has no `.github/` write scope (`IKITCLAW_WORKFLOWS_WRITE=1` is not set), so no workflow file was touched.

## Spec tensions (recorded, not resolved)

1. OIDC Discovery §3: "The algorithm RS256 MUST be included" in `id_token_signing_alg_values_supported`. OIDC Registration §2: the `id_token_signed_response_alg` default when omitted is RS256. RFC 9701 §6 says the same for `introspection_signed_response_alg`. The owner's PQ-default policy (ML-DSA-65 for new clients) therefore applies only to server-created clients/keysets, not to DCR clients that omit the parameter; the RFC default stays RS256. This is input for C-PQ.
2. RFC 7591 §3.2.2 permits a server to "substitute a valid value for any requested parameter of a client's metadata". Rejecting an unsupported alg with `invalid_client_metadata` is therefore this profile's local SHOULD, not an RFC MUST; silent substitution remains RFC-conformant outside the profile. Rust's 403 disabled-DCR response does not exercise this decision at all, hence the scenario stays draft rather than deviation.

Both tensions are also recorded in [`docs/standards-map.md`](standards-map.md); no scenario tests the omitted-parameter default.

## Forward note

ML-DSA / `kty: "AKP"` and the "PQ by default" hardening SHOULD belong to C-PQ; they are deliberately absent here. The classical algorithm set is built so C-PQ can append `ML-DSA-44/65/87` additively. Access-token algorithm selection per client stays a server-local option: no registered client-metadata parameter exists for it (D-ALG-2), so it is documented and not tested.
