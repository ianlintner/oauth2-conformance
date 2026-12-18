# SUT test-mode interface (contract v0.1)

What every server (system under test, SUT) must provide for the runner to exercise the `core` profile black-box. The runner never imports implementation code and never reads the SUT's database. This interface is test-mode only and must not exist in a production configuration.

The Rust reference implements it first, Python second; each is a scoped PR in its own repository. This document is the contract those PRs start from.

## 1. Conformance mode

- Enabled only by an explicit switch: `OAUTH2_CONFORMANCE_MODE=1` together with `OAUTH2_CONFORMANCE_SEED=/path/seed.yaml`.
- Everything below (seed loading, test login, readiness detail) exists only while conformance mode is on. With the mode off, the SUT must expose none of it.

## 2. Seed file

`OAUTH2_CONFORMANCE_SEED` points at a YAML (or JSON) file validated by [`schemas/seed.schema.json`](../schemas/seed.schema.json). Example: [`examples/seed.yaml`](../examples/seed.yaml).

- `issuer`: the issuer identifier the SUT advertises and puts in RFC 9207 `iss`. Must equal the externally reachable base URL the runner uses (no trailing-slash normalization by the SUT).
- `clients`: seeded clients. Confidential clients carry `client_secret` and a `client_secret_basic` or `client_secret_post` auth method; public clients set `public: true`, use method `none` and carry no secret. `redirect_uris` are registered verbatim; the SUT must not rewrite them.
- `users`: seeded resource owners with a username and password for the test login. `auto_approve_clients` lists client IDs for which consent is skipped.
- `signingKeys`: key IDs and algorithms the SUT must provision. The seed carries no private key material; the SUT generates or loads keys itself and publishes the public side.

### 2a. Seeded client JWKs (extended-grants, v0.5)

Additive, optional seed field; a port that does not implement `private_key_jwt` client auth or JAR request objects simply leaves it absent and is unaffected.

- A confidential client using `token_endpoint_auth_method: private_key_jwt` MUST also carry a `jwks` object: a public-only JWK set (RFC 7517) with a `keys` array (each key at minimum a `kty`, optionally `kid` and `alg`). The SUT uses these public keys to verify the client's signed assertions and JAR request objects.
- `jwks` holds **public key material only** — never a `d` (private) parameter. The seed never carries private keys. The `client-jwt` fixture's public `(x, y)` is the deterministic P-256 half of a key whose private half the runner derives at run time via [`examples/client-keys/generate.py`](../examples/client-keys/generate.py) and loads through `--sut-config` `clientKeys` (section 7.7). That private half is validated fail-closed and preloaded into the run-wide signing-key store; the `client-assertion` and `request-object` helpers sign with it whenever the requested `kid` matches a configured key, so the public half they publish is the registered JWK and a positive control verifies against it (a fresh ephemeral key is used only when the `kid` is not configured). The runner never mutates the seed, and the SUT must never trust a client-supplied `jwk` header as the registration credential (RFC 8725 section 3.10). `client-assertion-unregistered` and `client-assertion-rsa` are intentionally *not* in the seed: they are negative-control keys for multi-alg and mismatch tests.
- Keys are clearly labelled synthetic test fixtures and are valid only while conformance mode is on, like every other seeded credential.
- This field is additive: existing seeds without `jwks` remain valid, and `private_key_jwt` / JAR scenarios simply stay `draft` against a SUT that does not support them.

### 2b. Seed: protected resource registry (`resource`, C-08)

Additive, optional seed field for the `protected-resource-registry` capability (section 7.11); a SUT that does not implement it leaves it absent and is unaffected.

- `protected_resources`: array of `{ resource, scopes, allowed_clients }`.
  - `resource`: absolute `http(s)` URI **with a non-empty path** and no fragment (RFC 9728 section 3.1 path insertion; for example `https://resource.example.com/resource1`). Values are unique; a SUT must refuse to start on a duplicate `resource`.
  - `scopes`: scopes the resource accepts (array of nonempty strings, may be empty).
  - `allowed_clients`: `client_id` values permitted to request this resource (array of nonempty strings, may be empty). A client not listed gets RFC 8707 `invalid_target` for that `resource`.
- Synthetic, test-only values; the seed never carries credentials for a resource.
- Additive: existing seeds without the field remain valid. Reference deviation (not contract): the Rust server keys per-resource metadata by registry id (`/{id}`) rather than by RFC 9728 section 3.1 path; the contract follows the RFC and that difference stays an epic R-10 item.

### 2c. Seed: user authentication contexts (`resource`, C-08)

Additive, optional field for the `step-up-acr-login` capability (section 7.12).

- `users[].acr_levels`: array of nonempty strings, the authentication context class references (ACR values, RFC 9470 / OIDC Core `acr`) this user can assume at the test login, for example `urn:example:acr:basic`, `urn:mace:incommon:iap:silver`.
- Optional and additive. A user without `acr_levels` keeps today's behavior.

### 2d. Seed: signing algorithms (`alg-agility`)

Additive, optional seed surface for the `alg-agility` capability (section 7.15). Existing ports keep loading `examples/seed.yaml` unchanged; a port that does not implement the fields below is unaffected by their absence.

- `signingKeys[].alg` accepts the D-ALG-3 set `RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA`, plus the legacy `HS*` values for backward compatibility with existing seeds. C-PQ extends this additively with `ML-DSA-44|65|87`.
- Every `signingKeys` entry is provisioned and published in the issuer's JWKS: one **current** key per entry, with `kid`, `alg` and `use: sig` (RFC 7517 sections 4.2, 4.4, 4.5). The SUT generates or loads its own key material.
- A SUT that cannot provision **every** listed alg must refuse to start (no silent drop, no default substitution), exactly as for the rest of the seed: the fail-closed rule in section 5 and the readiness rule in section 4 apply. A partial seed must never become ready.
- Clients may carry `id_token_signed_response_alg` (OIDC Dynamic Client Registration 1.0 section 2) and `introspection_signed_response_alg` (RFC 9701 section 6). Their values are asymmetric D-ALG-3 algs only: `none` and `HS*` are rejected by the schema. A SUT that applies the seed must honour each per-client selection or refuse to start; it must not silently drop or substitute an alg.
- Newly generated RSA signing keys have a modulus of at least **3072 bits** (local alg-agility policy; 4096 is permitted). This is a MUST only inside the optional `alg-agility` profile and does not change the SHOULD-level `HARD-KEY-rsa-3072-default` in `hardening`.
- The seed **never** carries private keys. Every value here is a synthetic, test-only identifier; no private key material is accepted from the seed.
- The fixture [`examples/seed-alg-agility.yaml`](../examples/seed-alg-agility.yaml) is kept separate from `examples/seed.yaml` so ports that do not yet accept these fields keep loading the core seed.

### 2e. Seed versioning and compatibility (D-SEED-1..4)

This subsection is normative and additive. It does not relax any existing MUST in this contract.

- **D-SEED-1.** A seed MAY carry an optional top-level `seed_version` (integer, currently `1`; absent means `1`). A SUT MUST refuse to start on a `seed_version` greater than it supports.
- **D-SEED-2.** A SUT MUST ignore unknown top-level seed sections, logging one warning naming them; it MUST NOT fail startup for an unknown top-level key. Sections it recognises stay fail-closed (sections 2 and 5). The contract schema stays strict (`additionalProperties: false`) so contract fixtures remain validated.
- **D-SEED-3.** A SUT that does not support a seeded client's fields or auth method MUST skip that whole client with a warning; it MUST NOT apply a client partially. Scenarios using a skipped client MUST fail/defer, never pass vacuously.
- **D-SEED-4.** [`examples/seed.yaml`](../examples/seed.yaml) is the one canonical seed; capability overlays (`seed-logout.yaml`, `seed-alg-agility.yaml`) stay separate files.

Adoption note (non-normative): these are SUT-side interface rules. A port whose pinned release still rejects unknown seed fields has not implemented them yet and must not be reported as v1-compatible; running it against the canonical seed requires the port follow-up (or a locally trimmed seed in a scratch directory, as recorded in the coverage reports). This contract change adds the policy, schema and canonical fixtures only — port implementations and CI copying of the canonical `--sut-config` examples are separate tickets. In this revision the strict schema rejects a `seed_version` other than `1`; that schema-invalid abort is the fail-closed refusal required by D-SEED-1, and a future revision extends the schema when a v2 seed is specified.

The seed is applied once at startup, before readiness. The runner does not mutate it afterwards. A SUT that cannot apply the seed completely must not become ready, except that a SUT may skip a whole unsupported client under D-SEED-3 and still become ready; every recognised section a SUT does attempt stays fail-closed.

## 3. Non-interactive test login

The authorization endpoint must be drivable without a browser:

1. The runner sends `GET` on the authorization endpoint with the normal OAuth parameters.
2. If the user is unauthenticated, the SUT answers with its login step. The runner submits the seeded `username` and `password` as an `application/x-www-form-urlencoded` POST to the SUT's login form and keeps the session cookie.
3. For clients in the user's `auto_approve_clients`, consent is granted without a further prompt; for others the SUT shows its consent step, which the runner does not drive in v0.1 (such scenarios are `draft`).
4. The authorization response is the normal redirect to the registered `redirect_uri` (code, `state`, `iss`, or an error); the runner reads the `Location` header and does not follow it.

With the optional `step-up-acr-login` capability the runner may add one more form field naming the authentication context class to use (section 7.12). Without that capability the login POST carries exactly `username` and `password`.

The test login must not change any protocol behavior the profile tests: error handling, redirect validation, PKCE and `iss` rules apply exactly as in normal operation. Only credential entry and consent are automated.


## 3a. Device-grant verification (extended-grants, v0.4)

Owner-gated SUT interface extension; all ports implementing `extended-grants` must provide it.

- Seed: client `client-dev` (`client_secret_basic`, grant `urn:ietf:params:oauth:grant-type:device_code`, secret `test-only-dev-secret`) is in `examples/seed.yaml`.
- Verification: after the non-interactive test login (section 3), the runner first sends `GET <verifyPath>?user_code=<code>` with the session cookie (a status >= 400 fails the step). It reads every `<input type="hidden" name=".." value="..">` the page emits (values HTML-unescaped), then POSTs `application/x-www-form-urlencoded` those fields plus `user_code` and `action` (`approve` or `deny`) to the device verification endpoint (default `/oauth/device/verify`) with the session cookie. Field names are not predefined: the runner echoes whatever the page provides. If the page has no hidden inputs, the POST carries exactly `user_code` and `action`. This is the runner's `device-verify` helper (`with.username`, `with.password`, `with.user_code`, optional `action`, `loginPath`, `verifyPath`). Conformance mode only.
- Still out of scope (scenarios stay `draft`): SUT clock control (`expired_token`, `slow_down` +5s increase), duplicate form keys, client-assertion/JAR signing, seeded client JWKs.

## 4. Readiness

- `GET /health` (or the SUT's documented equivalent, declared in `conformance.yaml`) returns `200` only after the seed is applied (seeded clients it does not support are skipped whole under D-SEED-3, section 2e) and the server accepts OAuth requests; before that it returns non-2xx or refuses connections.
- The runner polls readiness with a bounded timeout and fails the run, not the scenarios, if the SUT never becomes ready.

## 5. Fail-closed rules

- Conformance mode with a production profile (production environment name, production database or secrets config, non-test issuer policy) must abort startup with a clear error. It must never log a warning and continue.
- Missing, unreadable or schema-invalid seed while conformance mode is on: abort startup. No partial seed, no defaults. The versioning/compatibility rules in section 2e qualify only unknown top-level sections and unsupported clients; every recognised section stays fail-closed.
- Seeded credentials (`client_secret`, `password`) are accepted only for the seeded identities and only while conformance mode is on; they are never valid in a normal-mode start.
- The test login is not reachable when conformance mode is off, and not reachable for users absent from the seed.
- Test-mode state is process-local to that run: no seed data persisted to a shared or production store.

## 6. Out of scope for v0.1

Clock control, admin/seed-reload endpoints, social login, sender-constrained tokens. Scenarios needing them stay `draft` until a later milestone extends this contract. Clock control, DPoP nonce mode, restart/multi-instance and mTLS are now specified, as optional capabilities, in section 7 (SUT interface v2).

## 7. SUT interface v2: optional capabilities

Additive and owner-gated. A SUT that implements none of this is still a valid v1 SUT; scenarios needing a capability it does not advertise stay `draft`/deferred. **Each capability is independent**: implement and advertise only what you support. Nothing here applies outside conformance mode (section 1); the fail-closed rules of section 5 cover every item below.

### 7.1 Advertisement

`GET /conformance/capabilities` returns `200` JSON validated by [`schemas/sut-capabilities.schema.json`](../schemas/sut-capabilities.schema.json):

```json
{ "interface_version": 2, "capabilities": ["test-clock", "dpop-nonce-mode", "restart", "multi-instance", "mtls", "storage-fault", "provider-base-url-configurable", "protected-resource-registry", "step-up-acr-login", "step-up-protected-resource", "key-rotation", "alg-agility"],
  "mtls": { "base_url": "https://127.0.0.1:8443" },
  "instances": ["http://127.0.0.1:8081", "http://127.0.0.1:8082"] }
```

`mtls` is required exactly when `mtls` is advertised, `instances` (at least two) exactly when `multi-instance` is. With conformance mode off the path is `404`, like every other `/conformance/*` path. `storage-fault` and `provider-base-url-configurable` (sections 7.9 and 7.10) need no companion fields: the former is a SUT control endpoint, the latter is an advertised promise about conformance-mode configuration. The three C-08 capabilities in sections 7.11 to 7.13 (`protected-resource-registry`, `step-up-acr-login`, `step-up-protected-resource`), `key-rotation` in section 7.14 and `alg-agility` in section 7.15 likewise need no companion fields. The **runner-owned** mock IdP in section 7.10 is harness configuration, not a SUT capability and never an advertisement.

The advertisement tells a **scenario author** which capabilities a SUT claims; the runner now checks it in a fail-closed preflight. `conformance check-capabilities --base-url URL [--sut-config FILE] [--json]` fetches the document with `Accept: application/json` and `redirect: 'manual'` (10-second timeout), validates it against [`schemas/sut-capabilities.schema.json`](../schemas/sut-capabilities.schema.json) with Ajv 2020-12, requires `interface_version: 2`, normalizes `mtls.base_url`/`instances` origins, and — when `--sut-config` is supplied — cross-checks every configured SUT-backed key: `mtls`, `instances`, `restart`, `mockIdp`, `stepUpAcrLogin`, `stepUpProtectedResource`, `rotateSigningKey`, `algAgility` and `pqDefault`. Runner-only keys (`logoutReceiver`, `metrics`) and capabilities the SUT advertises but the run does not use are ignored. `run --check-capabilities` performs the same preflight after parsing `--sut-config` and before starting any local receiver; a failure prints the report and exits `1` without running scenarios. `--base-url` or a malformed `--sut-config` is a usage error (exit `2`); fetch/HTTP/JSON/schema/mismatch failures are reported in the result (exit `1`) and never thrown. JSON output always goes to stdout with `ok`, `baseUrl`, `interfaceVersion`, `capabilities`, `mismatches`, `schemaErrors` and (only for transport/HTTP/parse failures) `error`; the text report writes `capabilities: FAIL` to stderr with error, schema and mismatch lines in that order. Advertised capabilities and harness configuration remain two independent claims, but a mismatch is now explicit rather than a cryptic HTTP 404.

### 7.2 `test-clock`

- `POST /conformance/clock` with `{"advance_seconds": N}` (integer, `0 <= N <= 31536000`) moves the SUT's notion of "now" forward by `N` seconds, cumulatively, for **every** time-dependent decision: token/code/`device_code`/`request_uri` expiry, `expires_in`-derived values, RFC 8628 polling `interval`/`slow_down`, the DPoP `iat` acceptance window, OIDC `auth_time`/`max_age`. Answers `200` `{"now": <epoch seconds>}`.
- The clock is monotonic: it cannot be set backwards or reset except by restarting the process. Anything else (`N` negative, fractional, missing) is `400`.
- Time moves only when advanced: the SUT clock is real time plus the accumulated offset, so scenarios stay deterministic as long as they advance by amounts well above real elapsed time.
- Issued timestamps (`iat`, `exp`) reflect the advanced clock, and relative lifetimes are computed from it.
- The offset is **process-local**. Runner side, `advance-clock` posts only to the primary `--base-url` (it has no `instance` option), so it advances only that process. Scenarios that combine `test-clock` with `multi-instance` (for example, expiry observed on another instance) are **unsupported**: the instances' clocks would diverge. Such scenarios must not be written or promoted.
- Runner input: `with.seconds` is an integer or a string of ASCII decimal digits (after `{{var}}` interpolation). Blank, whitespace-padded, signed, fractional, or non-decimal values (`1e3`, `0x10`) are rejected before any request is sent.

### 7.3 `dpop-nonce-mode` (RFC 9449 sections 8 and 9)

- `POST /conformance/dpop-nonce` with `{"required": true|false}` toggles server-provided nonces for both the token endpoint and resource requests; answers `200` `{"required": <bool>}`. Default is `false` (no nonce required).
- While `true`, a DPoP proof without a valid `nonce` claim is rejected exactly as RFC 9449 prescribes (`use_dpop_nonce` error at the token endpoint, `WWW-Authenticate: DPoP error="use_dpop_nonce"` at resource servers) with a fresh `DPoP-Nonce` response header; a proof carrying that nonce is accepted. Nonce values are opaque; the runner reads them from the header.
- Runner side: the helper fails closed on non-boolean input or a non-2xx answer. After a successful `{"required": true}` the runner registers a **per-scenario cleanup**: when the scenario ends (including a step failure that breaks the step loop), it POSTs `{"required": false}` to the same path in `finally` before the next scenario starts. A successful explicit `{"required": false}` step clears the registration so no redundant reset is sent; re-enabling registers a fresh cleanup. A reset that fails (network rejection or non-2xx) is reported on the scenario as `teardown: toggle reset failed [status]` and fails the scenario (exit `1`).

### 7.4 `restart`

- The **harness**, not the SUT, restarts the process. The SUT provides no endpoint; it must keep durable state (codes, grants, tokens, refresh families, replay records) across a restart of its own process, and must be ready (section 4) afterwards with the same seed re-applied idempotently.
- Process-local conformance state is exempt: the test clock offset and the DPoP nonce toggle reset on restart.
- Runner side: `use: sut-restart` runs the program configured in the harness's `--sut-config` (`restart.command`, executed directly without a shell, with `OAUTH2_CONFORMANCE_BASE_URL` in its environment). The command **must return only after the old process has exited**: the runner starts readiness polling after the command exits and does not first observe not-ready, so a command that returns early could let the old process answer `/health`. The runner then polls `restart.readyPath` (default `/health`) until `2xx`. A scenario can never choose the command.

### 7.5 `multi-instance`

- Several SUT processes share one durable store and one seed and are individually addressable at the advertised `instances` origins. The primary `--base-url` is one of them. Process-local state (test clock, DPoP nonce toggle) is per instance and the runner drives it on the primary only; do not combine those with multi-instance assertions. Used for replay across instances and persistence checks.
- Runner side: `use: request-on-instance` with `with.instance` (a name from `--sut-config` `instances`) plus `method`, `path`, `query`, `headers`, and `form` or `json`; values may use `{{var}}`.

### 7.6 `mtls` (RFC 8705)

- The SUT exposes a TLS listener at `mtls.base_url` that **requests but does not require** a client certificate (so a no-cert negative case is observable). Client certificates are validated against the seed's `mtls.client_ca` (a public CA certificate; the seed never carries private keys). Clients with `token_endpoint_auth_method: tls_client_auth` carry `tls_client_auth_subject_dn`; `tls_client_certificate_bound_access_tokens: true` binds issued tokens to the presented certificate via `cnf` `x5t#S256` (the base64url SHA-256 of the DER certificate, no padding).
- The SUT's server certificate and the client certificates/keys are harness-provisioned test fixtures. The runner holds the client private keys (`--sut-config` `mtls.clients`); the runner never writes them to a report and the SUT never receives one.
- Runner side: `use: mtls-request` with `with.cert` (a configured client certificate name; omit to connect without one) plus the same request fields as `request-on-instance`; the server is verified against `mtls.caFile`. `use: x5t-s256` with `with.cert` or `with.pem` returns `{ "x5t_s256": ... }` for comparison with a token's `cnf` claim.

### 7.7 Runner configuration (`--sut-config FILE`, JSON or YAML)

```yaml
instances: { a: http://127.0.0.1:8081, b: http://127.0.0.1:8082 }   # origins only
restart: { command: ./restart.sh, readyPath: /health, readyTimeoutMs: 60000 }
mtls:
  baseUrl: https://127.0.0.1:8443
  caFile: server-ca.pem
  clients: { client-mtls: { certFile: client.pem, keyFile: client.key } }
mockIdp:
  origin: http://127.0.0.1:8098   # runner-owned listener for section 7.10
stepUpAcrLogin: { acrField: acr }               # section 7.12; presence enables login-and-authorize with.acr
stepUpProtectedResource: { path: /conformance/protected }   # section 7.13
rotateSigningKey: { path: /conformance/rotate-signing-key }  # section 7.14; presence enables rotate-signing-key
algAgility: {}                                             # section 7.15; presence enables check-alg-jwks
pqDefault: {}                                              # section 7.16; additive optional pq-default probe
clientKeys:
  client-assertion: { keyFile: client-assertion.key.pem, alg: ES256 }   # registered private_key_jwt key
metrics:
  requestsTotal: oauth2_server_http_requests_total
  requestsByStatusClass: oauth2_server_http_requests_by_class_total
  statusClassLabel: status_class
  successStatusClass: '2xx'
  durationBucket: oauth2_server_http_request_duration_seconds_bucket
  durationCount: oauth2_server_http_request_duration_seconds_count
  failedAuthentications: oauth2_server_oauth_failed_authentications
```

Unknown keys are rejected. Relative paths resolve against the config file's directory. A helper whose capability is not configured in `--sut-config` (`sut-restart`, `request-on-instance`, `mtls-request`) throws, so the scenario fails (stable) or defers (draft) instead of passing vacuously. `advance-clock` itself requires a `2xx` from the SUT and throws otherwise.

`stepUpAcrLogin` takes only `acrField` (the login POST form field name, default `acr`); `stepUpProtectedResource` and `rotateSigningKey` take only `path` (must start with a single `/`). Unknown keys inside any of them are rejected. `algAgility` is an empty map: no companion values, but unknown keys are rejected, and `pqDefault` (section 7.16) is an empty map with the same shape. Unconfigured, `login-and-authorize` with `with.acr`, `use: step-up-protected-resource`, `use: rotate-signing-key` and `use: check-alg-jwks` throw.

The optional `metrics` map supplies Prometheus exposition family names to the operations §3.3 scenarios. The contract defines metric *behaviour* (a status-class counter, a duration histogram, a failed-authentication counter) but not the exported names, so scenarios reference semantic keys as `{{metrics.<key>}}` and each port supplies its own values. Unconfigured keys fail closed as unbound variables; family and label names are validated against Prometheus identifier grammars. See `reference/rust-operations-metrics.yaml` for the Rust reference mapping.

The optional `clientKeys` map supplies the runner the **private** halves of the registered `private_key_jwt` / JAR clients in the seed (section 2a). Each entry maps a `kid` (matching the seed's `jwks.keys[].kid`) to a `keyFile` holding a private key — PKCS#8/SEC1 EC, PKCS#1/PKCS#8 RSA, or ML-DSA PKCS#8 PEM, or a private JWK JSON document — plus an optional `alg`. The key is validated fail-closed: EC curves must be P-256/P-384/P-521 (never `secp256k1`), RSA moduli must be >= 2048 bits, AKP keys must be ML-DSA-44/65/87, and a declared `alg` must match the key's `kty`/`crv` exactly. An empty map, an empty `kid`, unknown entry keys, public-only keys and unreadable files are rejected. The private material is held only in the runner process: it is never exposed in `scope`, helper output, run reports, or stdout. Positive controls verify against the registered public JWK (via `kid`), so a RFC 8725 §3.10-compliant SUT need not trust a client-supplied `jwk` header. See [`examples/client-keys/README.md`](../examples/client-keys/README.md) and [`examples/sut-config/client-keys.yaml`](../examples/sut-config/client-keys.yaml).

### 7.8 OIDC logout registration and the runner's receiver (oidc-basic)

Additive and optional. Seed clients may carry (public values only; see [`schemas/seed.schema.json`](../schemas/seed.schema.json)): `post_logout_redirect_uris` (array), `backchannel_logout_uri`, `backchannel_logout_session_required`, `frontchannel_logout_uri`, `frontchannel_logout_session_required`. Every URI is `http`/`https` with no fragment. A SUT that applies the seed must either honour these fields or refuse to start; it must not silently drop them. The fixture is [`examples/seed-logout.yaml`](../examples/seed-logout.yaml), kept separate from `examples/seed.yaml` so ports that do not yet accept the fields keep loading the core seed.

- The logout endpoint is `GET /oauth/logout` (`id_token_hint`, `post_logout_redirect_uri`, `state`).
- Runner side: `use: logout` drives RP-initiated logout. `with.logoutPath` (default `/oauth/logout`) is the same-origin relative path, validated as a single-slash path (starts with `/`, not `//`) with no query (`?`), fragment (`#`) or backslash; non-string or invalid paths are rejected. `with.method` is `GET` (default) or `POST` (`application/x-www-form-urlencoded`, per RP-Initiated Logout §2); any other value throws. Optional params go in the query string for `GET` and in the form body for `POST` (the `logoutPath` itself never carries a query, so `GET` and `POST` agree on the exact request path). `with.session` is `'none'` (default) or `'reuse'`. With `'reuse'` the helper requires nonempty `with.username`/`with.password`, optional `with.loginPath` (default `/login`, fail-closed unless a valid single-slash relative path) and optional `with.acr` (nonempty string when supplied), computes the byte-identical `sessionKey` that `login-and-authorize` caches (both interpolate `loginPath`/`acr` with the same fail-closed `interpolate` and share one key builder), and throws `logout: no cached session for <username>` when `context.sessions` has no entry rather than logging in silently. The OP session cookie is forwarded as the lowercase `cookie` header. Optional params (`id_token_hint`, `post_logout_redirect_uri`, `state`, `client_id`) are sent only when present and nonempty after `{{var}}` interpolation; keys absent from `with` are omitted and a redirect is never injected. All string inputs interpolate fail-closed via `interpolate`, so an unbound `{{var}}` throws. On a `2xx`/`3xx` logout response the helper evicts `sessionKey` from `context.sessions` unless `with.keep_session: true` (safe after `POST /oauth/token` and before `use: read-logout-token`, since neither depends on `context.sessions`; `keep_session: true` supports multi-logout or cookie-replay tests).
- Back-channel: the SUT POSTs `application/x-www-form-urlencoded` `logout_token=<JWT>` to the client's `backchannel_logout_uri`. The **runner** owns the receiver: `--sut-config` `logoutReceiver: { origin: http://127.0.0.1:8099, path: /backchannel-logout }` (loopback `http` origin only, unknown keys rejected). The runner binds that fixed origin for the run; the seed must register the same URI. `use: read-logout-token` (`with.waitMs`, default 5000, max 60000) returns `{ "logout_token": ... }` for the next captured POST, or throws on timeout. Non-form posts get `415`, posts without `logout_token` get `400`, and neither is ever exposed as evidence. Unconfigured, the helper throws.
- Front-channel: capture the logout page with `capture: { page: text.body }` (new capture source: raw non-JSON response text), then `use: frontchannel-capture` with `with.body: "{{page}}"` returns `{ "iframe_srcs": [...] }` (http(s) iframe `src` values, entities decoded).
- Seed material is synthetic and valid only in conformance mode; the seed never carries private keys.

### 7.9 `storage-fault` (operations §3 readiness)

- `POST /conformance/storage-fault` with `{"enabled": true|false}` makes the SUT's storage health check fail while enabled (`true`) and restores it (`false`); answers `200` `{"enabled": <bool>}`. Default is `false`. Missing, non-boolean or malformed input is `400` and changes nothing.
- The injected failure is observed by the SUT's **own** readiness probe: `GET /ready` (or the documented equivalent declared in `conformance.yaml`) answers `503` with a storage-unhealthy body while the fault is enabled. The runner never fabricates readiness; it only toggles the fault and reads the answer. `GET /health` stays `200` so the runner's restart readiness polling remains usable (section 7.4).
- Conformance mode only: outside it the path is `404`, exactly like the other `/conformance/*` controls. The toggle is process-local and resets on restart (section 7.4). With `multi-instance`, it applies only to the addressed instance.
- Runner side: `use: storage-fault` with `with.enabled` (a boolean, or a `{{var}}` resolving to `true`/`false`) and optional `with.path` (default `/conformance/storage-fault`). A non-boolean value is rejected before any request; a non-2xx answer throws, so a SUT that does not offer the capability cannot make the scenario pass. The capability is a SUT endpoint, not a harness command: this keeps the semantics in the SUT, makes the same scenario portable across all four ports, and avoids letting a harness-side command fake the readiness result.
- Runner side: after a successful `{"enabled": true}` the runner registers a **per-scenario cleanup** that POSTs `{"enabled": false}` to the same path in `finally` when the scenario ends (including a failing step that skips a trailing explicit reset), so the next scenario sees a healthy store. A successful explicit `{"enabled": false}` step clears the registration; re-enabling registers a fresh one. Cleanups run LIFO; all run even if one fails. A failed reset is reported as `teardown: toggle reset failed [status]` and fails the scenario.

### 7.10 Runner-owned mock IdP (operations §4 social login)

- `--sut-config mockIdp: { origin: http://127.0.0.1:<port> }` binds a **runner-owned, loopback-only** synthetic identity provider for the run. `https`, non-loopback hosts, paths and unknown keys are rejected; the listener is closed when the run ends. No live identity provider is contacted and no real credential is used.
- The runner owns these endpoints (all synthetic, conformance-only):
  - `GET /authorize?state=…&redirect_uri=…[&code_challenge=…&code_challenge_method=S256]` answers `302` to **`redirect_uri` only when it is a loopback `http(s)` URI**, carrying a single-use `code` bound to `state`/`redirect_uri`/optional S256 challenge. Missing `state`, an external `redirect_uri` or an unsupported challenge method is `400` and issues no code.
  - `POST /token` (`application/x-www-form-urlencoded`) with `grant_type=authorization_code`, `code`, optional `redirect_uri` and S256 `code_verifier` answers `200` with a synthetic bearer access token; replayed codes and PKCE mismatches get `400` `invalid_grant`. A failed PKCE check does not consume the code.
  - `GET /userinfo` with the synthetic bearer token answers `200` with synthetic claims (`sub`, `email`, `email_verified`, `name`); missing/invalid tokens get `401`.
- Runner helper `use: mock-idp-authorize` with `with.location` (the SUT's captured login redirect, interpolated) follows **exactly one** redirect with `redirect: 'manual'` and returns the actual `302` response so the scenario captures `redirect.query.code` and `state` and replays the callback itself. It refuses a location that is not an absolute URL on the configured mock IdP origin, and throws when no `mockIdp` is configured. The helper never contacts the SUT callback.
- SUT side: a SUT that advertises `provider-base-url-configurable` accepts conformance-mode configuration pointing a social provider's authorize/token/userinfo base URLs at the configured mock IdP origin, and completes the code exchange against it using only the synthetic values it returns. The provider origin must never be hard-coded to a live provider in conformance mode once this capability is advertised. This is the capability the full round-trip scenario needs; a SUT without it stays `draft`/deferred.

### 7.11 `protected-resource-registry` (RFC 9728, RFC 8707)

- The SUT loads the seed's `protected_resources` (section 2b) and, for each entry, serves RFC 9728 metadata at `/.well-known/oauth-protected-resource` with the resource path inserted per section 3.1 (`https://resource.example.com/resource1` is served at `GET /.well-known/oauth-protected-resource/resource1`). The `resource` member of that document is identical to the seeded `resource` value.
- A well-known request for a path that is not a registered resource answers `404`, never another resource's document (a contract convention; RFC 9728 section 3.2 only says "an error response uses the applicable HTTP status code").
- Where the SUT accepts an RFC 8707 `resource` parameter, a registered `resource` whose `allowed_clients` does not include the requesting client, and an unregistered `resource`, are rejected with `400` `invalid_target`. Behavior for a SUT without any registry stays implementation policy (RFC 8707 section 2.2).
- Conformance mode only; advertised as `protected-resource-registry`. A SUT that cannot apply the registry completely must not become ready (section 2).
- Runner side: nothing new; scenarios use ordinary requests. Port impact: the Rust server must key metadata by resource path (today by registry id); Python, TypeScript and Go add the registry and the per-client `invalid_target` check.

### 7.12 `step-up-acr-login` (RFC 9470)

- The test login (section 3) accepts one optional extra `application/x-www-form-urlencoded` field, `acr` by default (the field name is the runner's `stepUpAcrLogin.acrField`; a port that names it differently documents it and the harness configures it). Its value must be one of the logged-in user's seeded `acr_levels` (section 2c).
- The SUT then authenticates the session at that authentication context class: the `acr` claim of ID tokens and JWT access tokens, the `acr` member of introspection responses and the `auth_time` are derived from it. An `acr` not in the user's `acr_levels` is a refused login (redirect to the login form with `error=`, as for bad credentials), never a silent default. Without the field the SUT behaves as before.
- Authorization requests carrying `acr_values` that the session's context cannot satisfy fail with `unmet_authentication_requirements` (RFC 9470 section 5); this contract does not change that requirement level.
- Runner side: `login-and-authorize` takes optional `with.acr` (string, `{{var}}` allowed). It throws `step-up-acr-login is not configured (set sutConfig.stepUpAcrLogin)` when the capability is not configured, so a draft defers instead of passing vacuously. It sends the configured field in the login POST and keys the cached session by ACR, so different ACRs never share a session. `session: none` and `session: reuse` skip the login POST and are rejected when `with.acr` is present; use `session: create` or omit `session`.
- Conformance mode only; advertised as `step-up-acr-login`.

### 7.13 `step-up-protected-resource` (RFC 9470 section 3)

- `GET <path>` (the runner's `stepUpProtectedResource.path`; the reference name is `/conformance/protected`) with `Authorization: Bearer <access token>` and optional query `acr=<required acr>` and `max_age=<seconds>`. The SUT validates the token as a bearer token and answers `200` when the token's `acr` equals the required value (when given) and its `auth_time` is within `max_age` seconds of now (when given).
- Otherwise it answers `401` with `WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="...", acr_values="<required acr>", max_age="<n>", resource_metadata="<RFC 9728 metadata URL>"` (`acr_values` / `max_age` present when the matching query parameter was given). An invalid, expired or unknown token is an ordinary `401` `error="invalid_token"` challenge.
- Conformance mode only; advertised as `step-up-protected-resource`.
- Runner side: `use: step-up-protected-resource` with `with.bearer` (string, `{{var}}` allowed), optional `with.acr` and `with.max_age`. It throws `no endpoint configured (set sutConfig.stepUpProtectedResource.path)` when unconfigured. The Bearer challenge's auth-params are parsed (multiple challenges, quoted strings with commas and escaped quotes, case-insensitive scheme) and returned as `body.authParams`, so scenarios assert `expect.json: { authParams: { error: ..., acr_values: ..., resource_metadata: ... } }`. A response with no `WWW-Authenticate` header carries no `authParams`; a `WWW-Authenticate` without a Bearer challenge throws.

### 7.14 `key-rotation` (JWKS rotation hardening)

- `POST /conformance/rotate-signing-key` takes JSON `{"alg": "<JWS alg>", "grace_seconds": N}` where `alg` is a nonempty string (the JWS `alg` whose signing key is rotated; e.g. `RS256`) and `grace_seconds` is an integer `0 <= N <= 31536000`. Missing, malformed or out-of-range input is `400` and changes nothing. Conformance mode only: outside it the path is `404`, exactly like every other `/conformance/*` control (section 5).
- Success is `200` with exactly `{"new_kid": "<kid>", "previous_kid": "<kid>"}`: two nonempty strings. The response **never** includes private key material, JWKs with `d`/`p`/`q`/`k`, or file paths; the runner rejects any response with extra members. `new_kid` is the kid of the new current signing key for `alg`; `previous_kid` is the kid of the key that was current before the call. A rotation from a SUT with no prior key for `alg` is out of scope for this optional capability.
- Semantics: the new key becomes the current signing key for `alg` immediately, so tokens issued afterwards carry `new_kid`. The previous public key remains published in the JWKS until `grace_seconds` have elapsed, then disappears from the JWKS; tokens already issued are not asserted to be revoked. The grace deadline uses the SUT's notion of now: wall clock **or the `test-clock` offset when that capability is also present** (section 7.2), so scenarios can advance time instead of sleeping. A SUT that has only wall-clock time must still honour the grace in seconds (not hours).
- For a multi-algorithm SUT (section 7.15), rotation of `alg` affects only that algorithm's current key: the current `kid` and published key of every other advertised `alg` are unchanged. The rotated algorithm's `previous_kid` remains published for its own grace period alongside the new key. This is an additive clarification for local policy `ALG-ROTATION-per-alg-independent`; it does not change any RFC requirement level.
- This is an **additive, optional** capability, independently advertised as `key-rotation`. A SUT that does not advertise it remains a valid v2 SUT. No scenario is promoted by this section: the port implementations (Rust R-10, Python, TypeScript T-10, Go G-10) are separate follow-ups, and scenario statuses flip only after a SUT that advertises `key-rotation` passes them.
- Local hardening policy `HARD-KEY-rsa-3072-default` (SHOULD, not a contract MUST) applies when a port generates a new RSA key: default to RSA-3072. Nothing here changes the requirement level of `requirements/jwks-key-rotation.yaml` (local policy at SHOULD), and no RFC 8725 level is upgraded.
- Runner side: `use: rotate-signing-key` with `with.alg` and `with.grace_seconds` (integers or `{{var}}` resolving to ASCII decimal digits), optional `with.path` (default `/conformance/rotate-signing-key`). It throws when no `rotateSigningKey.path` is configured in `--sut-config`, rejects malformed inputs before any request, requires a 2xx, and returns the exact response for `capture: { new_kid: body.new_kid, previous_kid: body.previous_kid }`. A non-2xx or a malformed body throws, so a SUT without the capability cannot make a draft pass vacuously.

### 7.15 `alg-agility` (signing-algorithm selection)

Additive and owner-gated (C-ALG/2). A SUT that does not advertise it remains a valid v2 SUT; the seed fields of section 2d are the SUT-side surface. The capability has no companion fields and no new SUT endpoint.

- A SUT advertising `alg-agility` provisions every `signingKeys` entry (section 2d) and honours every seeded per-client `id_token_signed_response_alg` / `introspection_signed_response_alg`, or refuses to start. It publishes one current keyed JWK per seeded `alg` with `kid`, `alg`, `use: sig`, and generates new RSA keys at >= 3072 bits.
- Runner side: `use: check-alg-jwks` with `with.metadata` and `with.jwks` (objects or `{{var}}`-interpolated JSON strings captured from ordinary discovery/JWKS requests), optional `with.algs` (metadata member names; defaults to `id_token_signing_alg_values_supported` and `introspection_signing_alg_values_supported`). It throws unless each asymmetric alg advertised in the checked members has a compatible **keyed** JWK (matching `kty`, `crv`, `alg` and `use`) and every JWK `alg` is consistent with its `kty`/`crv`. Missing metadata, an empty JWKS, an empty advertised alg set and a missing member all fail, so the step cannot pass vacuously. It also throws when `algAgility` is not configured in `--sut-config`.
- `use: check-alg-jwks` accepts `AKP` JWKs (RFC 9964 section 3: keyed `pub`, `alg`, `use: sig`, never `priv`/`d`) as compatible with the ML-DSA-* algs it checks; optional `with.require_pq_default: true` additionally requires `pqDefault` to be configured in `--sut-config`, `ML-DSA-65` in the checked metadata members (including `introspection_signing_alg_values_supported` when present), and a keyed `ML-DSA-65` `AKP` JWK in the JWKS. Without the capability the helper throws instead of passing vacuously.
- `use: check-alg-jwks` validates classical EC key MATERIAL, not only curve/metadata: an `ES384` (and every other EC alg) advertised requires a keyed EC JWK whose `x`/`y` public-point coordinates are present and canonical base64url of the curve's fixed octet length (RFC 7518 section 6.2.1), so a `crv: P-384` entry missing either coordinate cannot satisfy the check. A signing-alg metadata member must list only D-ALG-3/ML-DSA asymmetric algs: `none`, every `HS*` and any unknown value (e.g. `ML-DSA-999`) are a failure, not silently filtered. Two additive options settle the post-quantum fixture policy: `with.forbidden_algs` (a nonempty string array, e.g. `[ML-DSA-44]`) fails when any advertised value or any published key `alg` matches a forbidden value (so a SUT cannot publish an extra key at an opted-out level); `with.require_classical_fallback: true` (boolean) additionally requires a usable keyed classical signing key beside any non-classical key -- an `ES384`/P-384 EC key with usable point material, or a keyed RSA key of at least 3072 bits (the modulus is measured, matching `$rsaModulusBitsAtLeast`).
- `use: client-assertion` additionally accepts `with.key_kty: AKP` (with `with.alg` one of `ML-DSA-44/65/87`, default `ML-DSA-65`) and `with.tamper: wrong_sig_length`, which shortens the decoded signature bytes while keeping a well-formed JWS; a conforming SUT rejects it as `invalid_client`. The JWK in the helper body is the public side of the actual signing key, never a private key.
- No scenario is promoted by this section: the port implementations (R-ALG, T-ALG, G-ALG) are separate follow-ups. Scenarios needing this capability stay `draft` against a non-supporting SUT.
- **Runner plumbing (landed with C-PQ Ticket 2):** the AKP-JWK handling in `check-alg-jwks`, its `with.require_pq_default` option, and the `client-assertion` `AKP`/`wrong_sig_length` options above are implemented in the runner. `check-alg-jwks` recognises `AKP`/ML-DSA-* alongside the D-ALG-3 `ASYMMETRIC_ALGS` (RSA/EC/OKP), honours `with.require_pq_default` (and fails closed when `pqDefault` is not configured), `client-assertion` accepts `key_kty: AKP` and `tamper: wrong_sig_length`, and the `--sut-config` parser accepts `pqDefault` (see section 7.16). `scenarios/pqc/default/pq-default-server-created.yaml` (C-PQ Ticket 5) uses `require_pq_default`; a scenario that uses these options stays `draft` against a non-supporting SUT.

### 7.16 `pq-default` (post-quantum server-created defaults)

Additive and optional (C-PQ). It requires the `alg-agility` seed surface of section 2d: `--sut-config` pairs `algAgility: {}` with `pqDefault: {}`. A SUT that does not advertise `pq-default` remains a valid v2 SUT; no port must implement this capability until R-PQ.

- When started with `examples/seed-pqc-default.yaml` (which has **zero** `ML-DSA-*` `signingKeys`), a SUT advertising `pq-default` provisions an `ML-DSA-65` `AKP` signing key in `/.well-known/jwks.json` (keyed, `use: sig`, no private material) and advertises `ML-DSA-65` in `id_token_signing_alg_values_supported`, and in `introspection_signing_alg_values_supported` when that member is present.
- Server-created admin-API client defaults (ID token / JWT access token / JWT introspection) follow Local PQ policy and are documented in `docs/standards-map.md`, mirroring C-ALG D-ALG-2: DCR clients that omit `id_token_signed_response_alg` / `introspection_signed_response_alg` keep the OIDC Registration 2 / RFC 9701 6 `RS256` default. RFC 9964 registers every ML-DSA alg as Optional; nothing in this section changes an RFC requirement level.
- Harness procedure: general `pqc` scenarios run against a SUT started with `examples/seed-pqc.yaml` and `--sut-config` `algAgility: {}` plus `rotateSigningKey`. The `PQ-DEFAULT-local-policy-server-created` probe is a separate run: start the SUT with `OAUTH2_CONFORMANCE_SEED=examples/seed-pqc-default.yaml` and `--sut-config` containing `algAgility: {}` and `pqDefault: {}`, then run `pnpm conformance run --base-url URL --scenarios ../scenarios/pqc/default --requirements ../requirements --only PQ-DEFAULT-local-policy-server-created --sut-config <config>` with step `use: check-alg-jwks` and `with.require_pq_default: true`. The runner never loads or swaps seeds. The `--only` CLI flag, the `pqDefault: {}` `--sut-config` key, and the `with.require_pq_default` assertion land with **C-PQ Ticket 2** (runner plumbing); the command is executable against the checked-in `scenarios/pqc/default/pq-default-server-created.yaml` added by C-PQ Ticket 5.
- Runner side: `use: check-alg-jwks` with `with.require_pq_default: true` throws unless `pqDefault` is configured, then asserts the default key/advertisement above; no new step or SUT endpoint is introduced by this capability. **Runner plumbing (landed with C-PQ Ticket 2):** the runner's `--sut-config` parser accepts the `pqDefault: {}` key and `with.require_pq_default` is honoured (it still fails closed — throws — when `pqDefault` is not configured or the captured documents do not show an ML-DSA-65 key/advertisement from the SUT under test). `scenarios/pqc/default/pq-default-server-created.yaml` landed with C-PQ Ticket 5 and stays `draft` until a SUT advertises `pq-default` and passes it; no scenario is promoted by the contract alone.

No scenario is promoted by this contract: the SUT-side implementations are separate port work, and a scenario becomes `stable` only after it passes on a SUT that advertises the capability it uses.
