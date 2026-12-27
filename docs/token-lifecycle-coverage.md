# token-lifecycle coverage (contract v0.2, part 3/3)

Scenarios live in `scenarios/token-lifecycle/`, invariants in
`invariants/token-lifecycle.yaml`. Every scenario cites requirement ids from
`requirements/*-token-lifecycle.yaml` and the other v0.2 catalogs.

Measured against fresh conformance-mode SUTs from current port `origin/main`
(Rust `d63ffc64d50947c6db1eb40d4425ec67d7419f8f`, Python
`a794e7e179930075ae02d38cebadcb5e81293507`), seeded with the updated canonical
`examples/seed.yaml`: 38/38 scenarios pass on Rust (36 stable, 1
`reference-deviation`, 1 draft), 0 fail (Python: 37 pass, 0 fail, 1 pre-existing
draft defer).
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
covers the rotation branch of the disjunctive
`RFC9700-2.2.2-public-refresh-rotated-or-bound` MUST. It declares
`requiresConfig: [publicRefreshRotation]`, a runner-only `--sut-config` opt-in
(`publicRefreshRotation: {}`): deployments that satisfy §2.2.2 solely via
sender-constrained refresh tokens (DPoP/mTLS, `sender-constrained` profile) omit
the flag so the runner records the scenario as `deferred` (`steps=0`) instead of
failing the profile verdict. The canonical `examples/seed.yaml` adds
`client-public-refresh` (`public: true`, `token_endpoint_auth_method: none`,
`grant_types: [authorization_code, refresh_token]`, `scopes: [openid, read]`,
redirect `https://client.example/callback`) and adds it to `alice`'s
`auto_approve_clients`.

When enabled, the 16-step scenario executes two independent PKCE (`S256`)
authorization-code chains without a client secret:
- **Chain A (`ctrl-*`, positive control):** exchanges `ctrl_rt`, rotates to
  `ctrl_rt2`, redeems `ctrl_rt2` to `ctrl_rt3`, and redeems `ctrl_rt3` to
  `ctrl_rt4`, proving generation-1/2/3 refresh tokens are active and redeemable
  without replay.
- **Chain B (replay & family revocation):** exchanges `rt`, rotates to `rt2`,
  redeems `rt2` to `rt3`, replays `rt` (expects `400 invalid_grant` with
  `access_token` and `refresh_token` `$absent`), and then presents `rt3`
  (expects `400 invalid_grant` with both token fields `$absent`).

Successful token responses require `{ $nonemptyString: true }` (rejecting
non-string, empty, and whitespace-only values even on normalized token fields),
and rotation/redemption distinctness uses `{ $notEqualCapture: [a, b] }` to
compare raw uncoerced capture strings (`!==`) instead of substring matching on
coerced JSON/numbers.

Checkable live dual-SUT evidence and clean Rust build provenance are committed
in `docs/evidence/public-client-rotation-and-replay/` (outside the refresh-owned
`docs/reports/` tree; `SOURCE.md` and `rust-build-provenance.txt` pin the
SHA-256 digests of the scenario, `sut-config.yaml`, unmodified canonical
`examples/seed.yaml`, runner/schema files, `git archive` tarballs, full
workspace inputs, and the freshly built Rust binary):
- Rust `d63ffc64d50947c6db1eb40d4425ec67d7419f8f` (clean `cargo build --locked`
  binary `ea689f15…`): `rust-public-refresh-only.json` → `executed=1 passed=1
  failed=0 deferred=0 verdict=pass` (`steps=16`); `rust-token-lifecycle.json` →
  `executed=38 passed=38 failed=0 deferred=0 verdict=pass`. Without
  `--sut-config`, the scenario defers cleanly (`passed=37 deferred=1
  verdict=pass`).
- Python `a794e7e179930075ae02d38cebadcb5e81293507` (fresh `uv sync --frozen`):
  `python-public-refresh-only.json` → `executed=1 passed=1 failed=0 deferred=0
  verdict=pass` (`steps=16`); `python-token-lifecycle.json` → `executed=38
  passed=37 failed=0 deferred=1 verdict=pass` (the one defer is the
  pre-existing `client-auth.empty-secret-introspect-revoke`).
MUST-only coverage rose from 38/41 (92.7%) to 39/41 (95.1%).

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
