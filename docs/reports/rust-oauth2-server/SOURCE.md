# Report provenance for `rust-oauth2-server`

Source repository: https://github.com/ianlintner/rust-oauth2-server
CI artifact run: none (upstream `main` CI uploads no `conformance-report` artifact)
Manifest head SHA: `97b560f10789b3796fd5ecab52e1373d2bafb860`

No successful `main` push run with a `conformance-report` artifact was found at
collection time. The manifest snapshot remains claims-only, refreshed from
`conformance.yaml` on `main`.

## Local re-measurement reports added by C-V1-SEED/3

| Report file | Source | SUT head SHA | Contract tree | Result |
|---|---|---|---|---|
| `token-lifecycle.json` | Local Rust run (commands below) | `271099d2454626c3be0c88666d3dbc0e0a934b38` | contract tree with the 8 scenarios promoted to `stable` (assertions identical to `d5aa90a`) | 37 executed, 37 pass, 0 deferred, `verdict=pass` |
| `resource.json` | Local Rust run (commands below) | `271099d2454626c3be0c88666d3dbc0e0a934b38` | same contract tree | 35 executed, 22 pass, 13 deferred, `verdict=pass` |
| `hardening.json` | Local Rust run (commands below) | `271099d2454626c3be0c88666d3dbc0e0a934b38` | same contract tree | 42 executed, 32 pass, 10 deferred, `verdict=pass` |

These are local evidence artifacts, not upstream CI artifacts. The reports carry
the runner's default `contract: 0.1.0` version string rather than a port pin, so
`docs/STATUS.md` intentionally does not count them as measured port results; the
port manifest still pins `c10e6d15c9d3f5fd666d847365a3d97c7cb0c463`. Ports pick
up the promoted scenarios at their next pin bump (epic close-out).

Exact SUT start (from the upstream CI `conformance` job, adapted to a scratch
directory and a trimmed seed):

- `cargo build --locked` from a clean clone of `ianlintner/rust-oauth2-server`
  at `271099d2454626c3be0c88666d3dbc0e0a934b38`.
- `OAUTH2_CONFORMANCE_MODE=1 OAUTH2_ENV=test OAUTH2_DATABASE_URL='sqlite::memory:'`
  `OAUTH2_JWT_SECRET=test-jwt-secret-for-ci-only-do-not-use-in-production-32chars`
  `OAUTH2_SERVER_HOST=127.0.0.1 OAUTH2_SERVER_PORT=8080`
  `OAUTH2_CONFORMANCE_SEED=<scratch>/seed-rust.yaml`
  `OAUTH2_GOOGLE_CLIENT_ID=conformance-dummy-client`
  `OAUTH2_GOOGLE_CLIENT_SECRET=conformance-dummy-secret`
  `OAUTH2_GOOGLE_BASE_URL=http://127.0.0.1:8098`
  `target/debug/rust_oauth2_server`
- The unmodified `examples/seed.yaml` at this HEAD fails startup on this Rust
  SHA (`unknown field tls_client_auth_subject_dn`, a client-level field). The
  scratch seed drops the unsupported `client-mtls` client and its
  `auto_approve_clients` reference, plus the unrecognised top-level `mtls`,
  `protected_resources` and `seed_version` sections and the user-level
  `acr_levels` field, per decision D-SEED-3 (skip unsupported clients wholly).
  All clients used by the eight promoted scenarios, their grants, secrets and
  the user credentials are unchanged.
- Wait for `curl -sf http://127.0.0.1:8080/health` before running.

Runner commands (from `runner/`):

```
pnpm conformance run --base-url http://localhost:8080 --scenarios ../scenarios \
  --profile <token-lifecycle|resource|hardening> --implementation rust-oauth2-server \
  --sut-config <rust clone>/conformance/sut-config.operations.yaml \
  --report <scratch>/rust-<profile>.json
```
