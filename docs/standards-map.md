# Standards map

Requirement IDs against OAuth 2.1 (draft-ietf-oauth-v2-1, section numbers from -13), RFC 9700
(OAuth 2.0 Security BCP) and the FAPI 2.0 Security Profile (final, section 5.x).
"Hole" means no requirement exists. "Out" means deliberately excluded
(`docs/out-of-scope.md`). Clause numbers for OAuth 2.1 are a best-effort mapping of a
draft and can shift between drafts; RFC 9700 and FAPI 2.0 are final.

## OAuth 2.1 draft

| Section | Topic | Requirement IDs | Status |
|---|---|---|---|
| 2.3.1 | Redirect URI registration, exact match | `RFC6749-3.1.2-*`, `RFC9700-4.1.3-per-client-redirect-exact` (server side; 4.4.2.2 is a client duty), `RFC8252-7.3-*` | covered |
| 2.3.4 | Mix-up prevention | `RFC9207-2-*`, `RFC9207-3-*`, `HARD-4.4-metadata-endpoints-same-origin-policy` | covered (requirements) |
| 2.4 | Client authentication | `RFC6749-2.3-*`, `RFC7523-3-*` | covered |
| 4.1.1 | PKCE required for code flow | `RFC7636-4.1-code-challenge-required`, `RFC7636-4.2-*` | covered |
| 4.1.2 | Authorization response, `iss` | `RFC9207-2-*` | covered |
| 4.1.3 | Token request, single-use codes | `RFC6749-4.1.3-*`, `RFC9700-2.1.1-*` | covered |
| 4.2 | Client credentials | `RFC6749-4.4.*` | covered |
| 4.3 | Refresh, rotation or sender-constraint for public clients | `RFC9700-2.2.2-*`, `RFC9700-4.14.2-*` | covered |
| 5.1-5.3 | Bearer use, errors, no query-string tokens | `RFC6750-*`, `HARD-HOLE-query-access-token-rejected` | covered (query-token rejection is local MAY policy) |
| 7.1 | Access token privilege restriction (audience) | `RFC8707-*`, `RFC9068-3-aud-matches-resource` | covered (requirements) |
| 7.5.1-7.5.3 | Code injection, reuse | `RFC9700-4.5-code-replay`, `RFC9700-2.1.1-*`, `RFC7636-*` | covered |
| 7.5.4 | HTTP 307 redirect | `FAPI2-5.3.2.2-no-http-307` | covered (optional profile) |
| 7.9 | CSRF / `state` | `RFC9700-4.7-require-state-*` | covered |
| 7.10 | Clickjacking | `HARD-HOLE-clickjacking-framing-protection`, `HARD-HOLE-clickjacking-csp-also` | covered |
| 7.12 | Open redirection | `RFC6749-3.1.2-*`, `RPINIT-2-post-logout-redirect-*`, `OPS-4.4-post-login-redirect-validated` | covered |
| 7.13 | Transport security | `RFC9700-2.6-*`, `FAPI2-5.2.1-tls-12-bcp195` | covered |
| 7.14.1 | Mix-up defence via issuer identification | `RFC9207-*`, `RFC9207-2.3-issuer-matches-metadata-and-tokens` | covered |
| 7.14.2 | Mix-up defence via distinct redirect URIs | `RFC9700-4.1.3-per-client-redirect-exact` (server side; RFC 9700 4.4.2.2 is a client duty) | covered (weak: exact match only) |
| Removed | Implicit, ROPC | `RFC9700-2.1.2-implicit-grant-rejected-policy`, `RFC9700-2.4-ropc-prohibited` | covered |

## RFC 9700

| Section | Topic | Requirement IDs | Status |
|---|---|---|---|
| 2.1 | Redirect URI validation, code replay, PKCE | `RFC9700-2.1.1-*`, `RFC9700-2.1.2-*`, `RFC7636-*` | covered |
| 2.2 | Token replay prevention (sender-constraint) | `RFC9700-2.2.1-*`, `RFC9700-2.2.2-*`, `RFC9449-*`, `RFC8705-*` | covered |
| 2.3 | Access token privilege restriction (audience / resource) | `RFC8707-*` | covered |
| 2.4 | Resource owner password credentials | `RFC9700-2.4-ropc-prohibited` | covered |
| 2.5 | Client authentication, credential guessing | `RFC9700-2.5-*` | covered |
| 2.6 | TLS | `RFC9700-2.6-*` | covered |
| 4.1 | Insufficient redirect URI validation | `RFC6749-3.1.2-*` | covered |
| 4.2 | Credential leakage via referrer | `HARD-HOLE-referrer-policy-on-auth-pages`, `HARD-HOLE-no-third-party-content-on-auth-pages` | covered (SHOULD / local policy) |
| 4.3 | Credential leakage via browser history | out: client-side only — "Credentials or authorization codes in browser history can be harvested by anyone with access to the device"; single-use codes: `RFC9700-4.5-code-replay` | out (client-side) |
| 4.4 | Mix-up | `RFC9207-*`, `HARD-4.4-metadata-endpoints-same-origin-policy` (local policy); 4.4.2/4.4.2.2 are client duties, server-side checks are `RFC9207-2-*`, `RFC9700-4.1.3-*` | covered |
| 4.5 | Authorization code injection | `RFC9700-4.5-code-replay`, `RFC7636-*` | covered |
| 4.6 | CSRF | `RFC9700-4.7-require-state-*` | covered |
| 4.9 | Access token leakage at the RS (audience) | `RFC8707-*`, `RFC9728-*` | covered (requirements) |
| 4.10 | Misuse of stolen tokens | `RFC9449-*`, `RFC8705-*` | covered |
| 4.11 | Open redirector | `FAPI2-5.3.2.1-no-open-redirectors` | covered (optional) |
| 4.12 | 307 redirect | `FAPI2-5.3.2.2-no-http-307` | covered (optional) |
| 4.13 | Reverse proxy headers | `RFC9700-4.13-*` | covered |
| 4.14 | Refresh token protection | `RFC9700-4.14.2-*` | covered |
| 4.15 | Client impersonation | `RFC9700-2.5-*` | partial (no conformance seed hook yet for a client_id colliding with a user ID; draft scenario `hardening.holes.client-id-not-resource-identity` records the gap) |
| 4.16 | Clickjacking (framing of the authorization page) | `HARD-HOLE-clickjacking-framing-protection`, `HARD-HOLE-clickjacking-csp-also` | covered |

Plus RFC 8725 (JWT BCP) via `RFC8725-*`, RFC 9068 via `RFC9068-*`, RFC 9470 via `RFC9470-*`.

## FAPI 2.0 Security Profile

| Clause | Topic | Requirement IDs | Status |
|---|---|---|---|
| 5.2.1 | TLS 1.2+, BCP 195 | `FAPI2-5.2.1-tls-12-bcp195` | covered |
| 5.2.3 | No CORS on authorization endpoint | `FAPI2-5.2.3-no-cors-authz-endpoint` | covered |
| 5.3.2.1 | Discovery metadata | `RFC8414-*` | covered |
| 5.3.2.1 | No ROPC | `RFC9700-2.4-ropc-prohibited` | covered |
| 5.3.2.1 | Confidential clients only | `FAPI2-5.3.2.1-confidential-clients-only` | covered |
| 5.3.2.1 | Sender-constrained tokens only (DPoP or mTLS) | `FAPI2-5.3.2.1-only-sender-constrained-tokens`, `RFC9449-*`, `RFC8705-*` | covered |
| 5.3.2.1 | Client authentication methods | `FAPI2-5.3.2.1-client-auth-methods` | covered |
| 5.3.2.1 | No open redirectors | `FAPI2-5.3.2.1-no-open-redirectors` | covered |
| 5.3.2.1 | Issuer as string `aud` | `FAPI2-5.3.2.1-issuer-string-only` | covered |
| 5.3.2.1 | No refresh rotation by default | `FAPI2-5.3.2.1-no-refresh-rotation-default` | covered (conflicts with `RFC9700-4.14.2-*` rotation; profile-specific, see note) |
| 5.3.2.1 | 60 s code lifetime | `FAPI2-5.3.2.1-code-lifetime-60s` | covered |
| 5.3.2.1 | DPoP code binding | `FAPI2-5.3.2.1-dpop-code-binding` | covered |
| 5.3.2.1 | iat/nbf 0-10 s future | `FAPI2-5.3.2.1-future-iat-window-10s` | covered |
| 5.3.2.2 | `response_type=code` | `RFC6749-4.1.1-response-type-*` | covered |
| 5.3.2.2 | PAR required, client-authenticated | `FAPI2-5.3.2.2-par-required`, `RFC9126-2-par-client-auth` | covered |
| 5.3.2.2 | PKCE S256 | `FAPI2-5.3.2.2-pkce-s256-only`, `RFC7636-*` | covered |
| 5.3.2.2 | `redirect_uri` in PAR | `FAPI2-5.3.2.2-par-redirect-uri-required` | covered |
| 5.3.2.2 | `iss` response parameter | `RFC9207-2-*` | covered |
| 5.3.2.2 | No 307 | `FAPI2-5.3.2.2-no-http-307` | covered |
| 5.3.2.2 | PAR `request_uri` expiry < 600 s | `FAPI2-5.3.2.2-par-request-uri-expiry-600` | covered |
| 5.3.2.2 | OIDC nonce up to 64 chars | `FAPI2-5.3.2.2-oidc-nonce-64` | covered |
| 5.3.2.2 | No `http` redirect URIs | `RFC9700-2.6-no-http-redirect-uri` | covered |
| 5.3.2.2 | Code bound to client (reject if issued to other) | `RFC6749-4.1.3-*` | covered |
| 5.3.2.3 | `sub` returned / OIDC | `OIDC-2-id-token-sub` | covered |
| 5.3.3 | Client requirements | n/a | Out |
| 5.3.4 | Resource server requirements | `RFC6750-*`, `RFC9728-*` | partial: RS behaviour is Out |
| 5.4.1 | PS256 / ES256 / EdDSA only | `FAPI2-5.4.1-signing-algs-ps256-es256-eddsa` | covered |
| 5.4.1 | RSA >= 2048, P-256+ | `FAPI2-5.4.1-rsa-2048-minimum` | covered |
| 5.4.2 / 5.4.3 | JWKS handling, duplicate `kid` | `FAPI2-5.4.2-jwks-no-duplicate-kid`, `RFC7517-4.5-jwks-distinct-kid` | covered |
| Message Signing | Signed requests/responses | none | Out |

Note: `FAPI2-5.3.2.1-no-refresh-rotation-default` is MUST NOT and only gates when
`fapi2` is claimed; the general profile keeps RFC 9700 rotation requirements. Whether the
two can both pass is a policy decision for the claiming implementation.

## Former coverage holes (now mapped)

1. OAuth 2.1 5.1.1/5.1.2: query-string access tokens — `HARD-HOLE-query-access-token-rejected` (local MAY, server-checkable rejection).
2. OAuth 2.1 7.10 / RFC 9700 4.16 clickjacking on login/consent pages — `HARD-HOLE-clickjacking-framing-protection` (MUST, XFO or CSP accepted) and `HARD-HOLE-clickjacking-csp-also` (SHOULD, CSP).
3. RFC 9700 4.2 referrer leakage — `HARD-HOLE-referrer-policy-on-auth-pages`, `HARD-HOLE-no-third-party-content-on-auth-pages` (SHOULD / local policy).
4. RFC 9700 4.3 browser-history leakage — **out: client-side only**: "Credentials or authorization codes in browser history can be harvested by anyone with access to the device." No server-checkable requirement; single-use codes remain covered by `RFC9700-4.5-code-replay`.
5. RFC 9700 4.16 clickjacking — same requirement ids as item 2.
6. RFC 9700 4.15 client impersonation — `HARD-HOLE-client-id-not-resource-identity` (SHOULD NOT / conditional MUST). Draft scenario only: it cannot exercise 4.15.1 with the current seed interface, so 4.15 remains partial.

RSA signing-key strength: `RFC8725-3.2-no-weak-algorithms` keeps the 2048-bit MUST NOT floor; `HARD-KEY-rsa-3072-default` and `HARD-KEY-prefer-ec-eddsa` are SHOULD-level local policy (NIST SP 800-57 Pt.1 / SP 800-131A, CNSA 2.0), never attributed to RFC 8725.

C-PQ forward note: TLS 1.3 deployments should be ready to negotiate the hybrid `X25519MLKEM768` key share as part of post-quantum readiness. This contract does not test TLS, so no requirement or scenario is defined for it.

## Signing-algorithm agility (optional `alg-agility` profile, C-ALG)

The `alg-agility` profile is an OPTIONAL contract v1.1 track. It does not change the frozen v1.0 `hardening` profile or any v1.0 requirement. The classical algorithm set is `RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA`; ML-DSA / `kty: "AKP"` belongs to C-PQ and must ship in the same contract release.

| Clause | Requirement | Level | Status | Note |
|---|---|---|---|---|
| RFC 7517 4.4 / 4.2 / 4.5; OIDC Discovery 3 | `ALG-JWKS-key-per-advertised-alg` | SHOULD | `reference-deviation` (R-ALG) | One current key per advertised asymmetric alg; `kid`/`alg`/`use: sig`. Correlation is local policy at SHOULD. |
| OIDC Discovery 3; RFC 9701 7 | `ALG-METADATA-advertised-algs-issuable` | MUST | draft (seed/capability) | Advertise only issuable algs; RS256 must be included per Discovery; no `none`/HS* alongside asymmetric keys (local interpretation). |
| RFC 7518 3.1 table, 3.3/3.4/3.5; RFC 8037 2/3.1; RFC 8725 3.1 | `ALG-JWKS-alg-matches-kty` | MUST | `reference-deviation` (R-ALG) | Alg-to-kty/crv mapping is paraphrased from RFC 7518 §3.3/§3.4/§3.5 (RSA, EC P-256/P-384/P-521) and RFC 8037 §2/§3.1 (OKP Ed25519/Ed448 for EdDSA), not a quote from RFC 7518 §3.1 Table 1. |
| RFC 8725 3.1 | `ALG-VERIFY-alg-kty-mismatch-rejected` | MUST | draft (needs trusted runner key) | Cross-asymmetric mismatch (e.g. ES256 header with RSA JWK); distinct from `RFC8725-3.1-key-algorithm-confusion` (HS-with-public-key). Rust returns 401 but the runner signs with a throwaway key the SUT never registered, so the rejection does not isolate alg/kty validation; no positive control authenticates the seeded client. |
| OIDC Registration 2; OIDC Core 3.1.3.7 | `ALG-CLIENT-id-token-signed-response-alg` | MUST | draft (seed/capability) | ID token uses the client's registered `id_token_signed_response_alg`; `kid` (RFC 7517 §4.5) resolves in JWKS. |
| RFC 9701 6 | `ALG-CLIENT-introspection-signed-response-alg` | MUST | draft (seed/capability) | JWT introspection response uses the registered `introspection_signed_response_alg`. |
| RFC 7591 3.2.2; OIDC Registration 3.3 | `ALG-REG-unsupported-alg-rejected` | SHOULD | draft (DCR disabled) | Unsupported alg gets `invalid_client_metadata` (RFC permits substitution, hence SHOULD). Error *shape* stays `RFC7591-3.2.2-reg-error-format`. |
| Local alg-agility policy | `ALG-REG-existing-client-alg-stable` | MUST | draft (seed/rotation) | No silent alg switch for existing clients across rotation/default changes. |
| Local alg-agility policy | `ALG-ROTATION-per-alg-independent` | SHOULD | draft (seed/rotation) | Rotating one alg's key leaves other algs' current `kid` unchanged; reuses section 7.14 `rotate-signing-key`. |
| Local alg-agility policy | `ALG-JWKS-classical-fallback-published` | SHOULD | `reference-deviation` (R-ALG) | Classical fallback (ES384 or RSA ≥3072) always published alongside any non-classical key; C-PQ input. |
| Local alg-agility policy | `ALG-KEY-rsa-3072-new-keys` | MUST | `reference-deviation` (R-ALG) | ≥3072 bits for newly generated RSA keys, inside this optional profile only (V1-RELEASE-PLAN D6). Distinct from `HARD-KEY-rsa-3072-default` (hardening SHOULD, unchanged). |

Spec tensions recorded, not resolved:

1. OIDC Discovery 3 says "The algorithm RS256 MUST be included" in `id_token_signing_alg_values_supported`. OIDC Registration 2 says the `id_token_signed_response_alg` default, when omitted, is RS256. The owner's PQ-default policy therefore applies to server-created clients/keysets, not to DCR clients that omit the parameter; RFC default RS256 stays. Input for C-PQ.
2. RFC 7591 3.2.2 says the server "MAY choose to substitute a valid value for any requested parameter of a client's metadata". Rejecting an unsupported alg with `invalid_client_metadata` is therefore a local SHOULD in this profile, not an RFC MUST; silent substitution remains RFC-conformant outside this profile.
3. OIDC Registration 2 states verbatim: "The default, if omitted, is RS256." RFC 9701 6 states the same for `introspection_signed_response_alg`. No `ALG-REG-omitted-defaults-rs256` scenario is added: in `examples/seed-alg-agility.yaml` each client pins the fields it exercises (client-es384 only `id_token_signed_response_alg`, client-ps256 both fields), so the harness has no client that omits either field; the omitted case is already stated by the cited spec text above, and asserting it would encode the spec tension with the owner's PQ-default policy as a testable MUST. It stays a standards-map note and input for C-PQ.

## Post-quantum signing (optional `pqc` profile, C-PQ)

RFC 9964 (*ML-DSA for JOSE and COSE*, Proposed Standard, May 2026) registers `ML-DSA-44/65/87` with "JOSE Implementation Requirements: Optional". No requirement below attributes the algorithm choice to an RFC: RFC MUSTs cited are key-shape and validation rules, while the ML-DSA-65 default and the classical fallback are Local PQ policy (owner decision 2026-12-07). The `pqc` profile is OPTIONAL; `PQ-DEFAULT-local-policy-server-created` is also a `hardening` SHOULD under the owner's 2026-12-14 Branch B choice. No port must implement the additive `pq-default` capability (contract section 7.16) until R-PQ.

| Clause | Requirement | Level | Status | Note |
|---|---|---|---|---|
| RFC 9964 3 (AKP: `alg`/`pub` REQUIRED, `priv` MUST NOT in public keys); RFC 7517 4.2/4.4/4.5 | `PQ-JWKS-akp-key-shape` | MUST | draft (C-PQ tickets 2-5) | Keyed AKP JWKs with `alg`, `pub`, `kid`, `use: sig`, no `priv`/`d`. |
| OIDC Discovery 3; RFC 9701 7 | `PQ-METADATA-ml-dsa-advertised-issuable` | MUST | draft (C-PQ tickets 2-5) | Every advertised ML-DSA alg is issuable; RS256 stays, no `none`/HS* beside asymmetric algs. |
| RFC 9964 7.3/7.4, Table 1 | `PQ-JWKS-akp-pub-matches-sig` | MUST | draft (C-PQ tickets 2-5) | Pub/kid match and Table 1 signature lengths (3309 / 4627 bytes); mismatched kty rejected. |
| OIDC Registration 2; RFC 9701 6; D-ALG-2 | `PQ-CLIENT-id-token-signed-response-alg-ml-dsa` | MUST | draft (C-PQ tickets 2-5) | Per-client registered ML-DSA alg; no invented parameter for JWT access tokens/introspection. |
| Local PQ policy | `PQ-FALLBACK-classical-published-and-selectable` | SHOULD | draft (C-PQ tickets 2-5) | ES384 or RSA ≥3072 always published; per-client choice, never per deployment. |
| Local PQ policy | `PQ-DEFAULT-local-policy-server-created` | SHOULD | draft (C-PQ ticket 5) | Server-created defaults under `seed-pqc-default.yaml`; also a `hardening` SHOULD (Branch B). |
| Local PQ policy; RFC 9964 Table 1 | `PQ-SIZE-encoded-token-budget` | SHOULD | draft (C-PQ ticket 5) | 3309 raw signature bytes (RFC 9964 Table 1) → 4412 base64url chars (RFC 7515 Annex C) for ML-DSA-65; ML-DSA-44 is the header-constrained opt-in; no port byte limit imposed. |

D-ALG-2 (server-created client defaults) is mirrored here: OIDC Registration 2 says the `id_token_signed_response_alg` default, when omitted, is RS256, and RFC 9701 6 says the same for introspection. The owner's PQ-default policy therefore applies to **server-created** keysets and admin-API clients only (ID token / JWT access token / JWT introspection), not to DCR clients that omit the parameter. `examples/seed-pqc-default.yaml` has no ML-DSA signing keys so the `pq-default` probe cannot pass vacuously; the contract never swaps seeds inside the runner.

Deployment note (documented, not tested): TLS 1.3 deployments should negotiate hybrid `X25519MLKEM768` by default and `SecP384r1MLKEM1024` where the stack supports it (owner direction 2026-12-07). There is no TLS requirement in `pqc` and this contract does not test TLS; adding a TLS scenario family is out of scope.
