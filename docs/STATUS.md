# Conformance status

> Auto-generated from the checked-out contract by `runner/src/cli.ts status`.
> Do not edit by hand: CI regenerates this file and fails when it is stale.

## Contract

| Profile | Stable | Reference-deviation | Draft | Scenarios | MUST / MUST NOT with a stable scenario | Requirements |
|---|---|---|---|---|---|---|
| `admin-api` | 0 | 0 | 0 | 0 | 0 / 46 (0%) | 52 |
| `alg-agility` | 0 | 4 | 8 | 12 | 0 / 7 (0%) | 11 |
| `core` | 40 | 2 | 2 | 44 | 41 / 45 (91%) | 55 |
| `extended-grants` | 8 | 1 | 42 | 51 | 6 / 61 (10%) | 70 |
| `fapi2` | 0 | 0 | 0 | 0 | 0 / 26 (0%) | 32 |
| `hardening` | 22 | 5 | 15 | 42 | 10 / 18 (56%) | 36 |
| `oidc-basic` | 13 | 0 | 6 | 19 | 11 / 30 (37%) | 39 |
| `operations` | 15 | 0 | 12 | 27 | 13 / 18 (72%) | 27 |
| `pkce` | 0 | 0 | 2 | 2 | 0 / 2 (0%) | 2 |
| `pqc` | 0 | 0 | 12 | 12 | 0 / 4 (0%) | 7 |
| `resource` | 18 | 8 | 9 | 35 | 10 / 15 (67%) | 36 |
| `sender-constrained` | 12 | 0 | 23 | 35 | 9 / 22 (41%) | 35 |
| `token-lifecycle` | 30 | 6 | 1 | 37 | 34 / 41 (83%) | 69 |
| **Total** | **158** | **26** | **132** | **316** | **134 / 335 (40%)** | **471** |

## Ports

| Implementation | Pinned contract | Snapshot | `admin-api` | `alg-agility` | `core` | `extended-grants` | `fapi2` | `hardening` | `oidc-basic` | `operations` | `pkce` | `pqc` | `resource` | `sender-constrained` | `token-lifecycle` |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `go-oauth2-server` | `22561c277a83` | `ianlintner/go-oauth2-server@06018742e93f` | — | — | claimed (no report at pin) | claimed (no report at pin) | — | — | claimed (no report at pin) | claimed (no report at pin) | — | — | — | claimed (no report at pin) | claimed (no report at pin) |
| `python-oauth2-server` | `c10e6d15c9d3` | `ianlintner/python-oauth2-server@fea47b70afa7` | — | — | claimed: 41 pass / 0 fail / 3 deferred | claimed: 18 pass / 0 fail / 33 deferred | — | — | claimed: 13 pass / 0 fail / 6 deferred | claimed: 17 pass / 0 fail / 10 deferred | — | — | — | claimed: 13 pass / 0 fail / 22 deferred | claimed: 34 pass / 0 fail / 3 deferred |
| `rust-oauth2-server` | `c10e6d15c9d3` | `ianlintner/rust-oauth2-server@97b560f10789` | — | — | claimed (no report at pin) | claimed (no report at pin) | — | — | claimed (no report at pin) | claimed (no report at pin) | — | — | — | claimed (no report at pin) | claimed (no report at pin) |
| `ts-oauth2-server` | `4b1a34f275d7` | `ianlintner/typescript-oauth2-server@271fe4fa33e5` | — | — | claimed (no report at pin) | claimed (no report at pin) | — | — | claimed (no report at pin) | claimed (no report at pin) | — | — | — | claimed (no report at pin); 4 deviations | claimed (no report at pin) |

### Declared deviations

- `ts-oauth2-server` · `RFC8705-3.1-cnf-x5t-binding` (`sender-constrained`): Owner-approved temporary deviation (Ian 2026-12-10): TS conformance harness has no mTLS listener and does not issue cnf.x5t#S256 certificate-bound tokens; RFC 8705 mTLS parity is a future follow-up.
- `ts-oauth2-server` · `RFC8705-3.3-discovery-cert-bound-tokens` (`sender-constrained`): Owner-approved temporary deviation (Ian 2026-12-10): TS metadata does not advertise tls_client_certificate_bound_access_tokens because the mTLS listener and RFC 8705 certificate-bound tokens are not implemented in the conformance harness; tracked as a future mTLS parity follow-up.
- `ts-oauth2-server` · `RFC8705-3-resource-cert-must-match` (`sender-constrained`): Owner-approved temporary deviation (Ian 2026-12-10): TS conformance harness has no mTLS listener and cannot enforce presented-client-cert matching on the resource; RFC 8705 mTLS parity is a future follow-up.
- `ts-oauth2-server` · `RFC8705-2.1-tls-client-auth-subject-dn` (`sender-constrained`): Owner-approved temporary deviation (Ian 2026-12-10): TS conformance harness has no mTLS listener and cannot authenticate clients by their RFC 8705 tls_client_auth subject DN; tracked as a future mTLS parity follow-up.
