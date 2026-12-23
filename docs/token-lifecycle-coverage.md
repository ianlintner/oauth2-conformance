# token-lifecycle coverage (contract v0.2, part 3/3)

Scenarios live in `scenarios/token-lifecycle/`, invariants in
`invariants/token-lifecycle.yaml`. Every scenario cites requirement ids from
`requirements/*-token-lifecycle.yaml` and the other v0.2 catalogs.

Measured against fresh conformance-mode SUTs from current port `origin/main`
(Rust `d63ffc64d50947c6db1eb40d4425ec67d7419f8f`, Python
`a794e7e179930075ae02d38cebadcb5e81293507`), seeded with the updated canonical
`examples/seed.yaml`: 36 stable scenarios plus 1 `reference-deviation`
scenario pass on Rust, 0 fail (Python: 37 pass, 1 pre-existing draft defer).
Profile-wide requirement coverage is 55/69 (79.7%); the MUST/NOT ratio is
39/41 (95.1%) in `docs/STATUS.md`. The five formerly stale deviations were
promoted after `outcome: pass` in
`docs/evidence/rust-oauth2-server/token-lifecycle.json` and in
`docs/reports/python-oauth2-server/token-lifecycle.json` (where they were
recorded under their former `reference-deviation` status), with no contrary
outcome in any committed report. The remaining MUST gaps are
`RFC7009-2.1-token-owned-by-client` (cross-client, pending O3) and
`RFC7662-4-expiry-checked` (pending Rust `test-clock` in R-12).

## Runner extensions added in part 3/3

The four runner features this part scoped are implemented and unit-tested
(`runner/test/matchers.test.ts`) plus the schema/validation plumbing:

- JWT header/payload captures — `capture: <name>: jwt.<var>.<header|payload>.<field>`
  decodes a previously-captured JWT and extracts a claim or header field.
- `$contains` matcher — asserts an array member contains a value.
- `$nonempty` matcher — asserts an array member is non-empty.
- `$absent` matcher — asserts a member is absent (the first absence assertion).
- `{{var}}` interpolation inside `expect.json` / `expect.headers` string values,
  so a decoded claim (e.g. `jwt.at.payload.iss`) can be compared against a
  response-observable field (e.g. the metadata `issuer`).

## Reference deviations (RFC wins over Rust)

One scenario remains `status: reference-deviation`: reported, not
build-breaking. The RFC basis, not the SUT behavior, is what the scenario
asserts. The 5 stale deviations promoted on C-V1-SEED/3 are no longer listed
here; their notes now record the re-measurement evidence.

| Scenario | Requirement | RFC basis | Rust behavior |
|---|---|---|---|
| token-lifecycle.revocation.cross-client | RFC7009-2.1-token-owned-by-client (MUST) | RFC 7009 2.1: the server verifies the token was issued to the authenticated client and refuses otherwise. | 200, and the token is revoked. |

`RFC6749-4.4.2` and `RFC6749-6-refresh-client-authentication` are covered by
both the stable wrong-secret scenarios and the promoted missing-credentials
variants.

## MUST / MUST NOT requirements with no scenario

| Requirement | Level | Reason |
|---|---|---|
| RFC7662-4-expiry-checked | MUST | Needs a short-TTL token or a controllable clock. Neither the seed schema nor the runner can produce an expired token. SUT interface change, owner-gated (all ports). |

## Public-client refresh rotation (C-V1-PROMOTE-A/10)

`token-lifecycle.refresh.public-client-rotation-and-replay` is `stable` and
covers `RFC9700-2.2.2-public-refresh-rotated-or-bound` (MUST). The canonical
`examples/seed.yaml` gained an additive public client `client-public-refresh`
(`public: true`, `token_endpoint_auth_method: none`, `grant_types:
[authorization_code, refresh_token]`, `scopes: [openid, read]`, redirect
`https://client.example/callback`) and `alice`'s `auto_approve_clients`, so the
headless authorization-code + PKCE (S256) flow needs no consent step and no
client secret. The scenario captures `rt1` as `rt` from the code exchange,
rotates it at `/token` (200, a non-empty `access_token` member and a distinct
refresh token captured as `rt2`, checked with the runner's `$notContains`
capture assertion), then asserts `400 invalid_grant` for the replayed `rt1` and
the family-revoked `rt2`. Access-token freshness is not compared: presence of
a newly issued member is the assertion.

Fresh live dual-SUT validation on the exact pinned `origin/main` commits, both
started in conformance mode with the updated canonical seed (seeded client
count 12 on Python, zero startup failures):
- Rust `d63ffc64d50947c6db1eb40d4425ec67d7419f8f` (`cargo build --locked`):
  `pnpm conformance run --base-url http://localhost:8080 --scenarios ../scenarios
  --requirements ../requirements --profile token-lifecycle` → `executed=38
  passed=38 failed=0 deferred=0 verdict=pass`; new scenario alone → `PASS`.
- Python `a794e7e179930075ae02d38cebadcb5e81293507` (`uv sync --locked`): same
  command → `executed=38 passed=37 failed=0 deferred=1 verdict=pass` (the one
  defer is the pre-existing `client-auth.empty-secret-introspect-revoke`);
  new scenario alone → `PASS`. No assertions were weakened and no previously
  stable scenario regressed. MUST-only coverage rose from 38/41 (92.7%) to
  39/41 (95.1%).

## Other uncovered requirements (SHOULD / SHOULD NOT / MAY)

| Requirement | Level | Reason |
|---|---|---|
| RFC7009-2.1-access-revocation-may-cascade | MAY | Optional behavior. |
| RFC8414-2-grant-types-supported, -token-endpoint-auth-methods | MAY | Optional metadata. |
| RFC9068-2.2.3-scope-claim, RFC9068-3-aud-matches-resource | SHOULD | Need JWT payload decode against a granted scope/resource; the token's own `scope`/`aud` claims are captured but not yet asserted inline. |
| RFC7517-4.5-jwks-distinct-kid, -jwks-rollover-overlap | SHOULD / MAY | Need a populated JWKS and key rotation control. |
| RFC6749-1.4-opaque-access-token | MAY | The SUT issues JWTs; opaque mode is not a SUT option. |
| RFC9700-4.14.2-refresh-inactivity-expiry | SHOULD | Needs controllable clock. |
| RFC9700-4.14.2-refresh-revoked-on-security-event | MAY | No SUT security-event trigger. |
| RFC7523-3-client-assertion-* | MAY | No private_key_jwt client in the seed. |

`RFC6749-4.4.3-cc-no-refresh-token` and `RFC7662-2.2-inactive-no-detail` (both
SHOULD NOT) are now asserted with the `$absent` matcher in stable scenarios
(`client-credentials/no-refresh-token.yaml` and
`introspection/inactive-no-detail.yaml`) and are no longer uncovered.

## Invariants

`invariants/token-lifecycle.yaml` names 12 invariants, each against one
requirement. Like the core catalog they are declarative; the runner has no
trace layer yet, so invariants are cited by scenario notes rather than wired
into trace checks (a future architecture-layer task).
