# Promotion evidence for `token-lifecycle.refresh.public-client-rotation-and-replay` (C-V1-PROMOTE-A/10)

This directory holds the fresh live dual-SUT conformance reports backing the
promotion of `token-lifecycle.refresh.public-client-rotation-and-replay` to
`status: stable`. It lives outside the collector-owned
`docs/reports/<implementation>/` tree so `refresh-ports` never deletes or
overwrites it, and `docs/STATUS.md` does not double-count these reports as
pinned port snapshots (they record the runner's default `contract: 0.1.0`).

## Reports

| Report file | SUT implementation | SUT commit | Scope | Outcome |
|---|---|---|---|---|
| `rust-public-refresh-only.json` | `rust-oauth2-server` | `d63ffc64d50947c6db1eb40d4425ec67d7419f8f` | `--only RFC9700-2.2.2-public-refresh-rotated-or-bound` | `executed=1 passed=1 failed=0 deferred=0 verdict=pass` (`steps=8`) |
| `rust-token-lifecycle.json` | `rust-oauth2-server` | `d63ffc64d50947c6db1eb40d4425ec67d7419f8f` | `--profile token-lifecycle` | `executed=38 passed=38 failed=0 deferred=0 verdict=pass` |
| `python-public-refresh-only.json` | `python-oauth2-server` | `a794e7e179930075ae02d38cebadcb5e81293507` | `--only RFC9700-2.2.2-public-refresh-rotated-or-bound` | `executed=1 passed=1 failed=0 deferred=0 verdict=pass` (`steps=8`) |
| `python-token-lifecycle.json` | `python-oauth2-server` | `a794e7e179930075ae02d38cebadcb5e81293507` | `--profile token-lifecycle` | `executed=38 passed=37 failed=0 deferred=1 verdict=pass` |

The single Python deferral is the pre-existing draft scenario
`token-lifecycle.client-auth.empty-secret-introspect-revoke`.

## Pinned inputs (SHA-256)

Verified identically on the worktree and on the `lane-box` execution host:

| Artifact | SHA-256 |
|---|---|
| `examples/seed.yaml` | `956308b768e0f507c37e9906dbcebd5e6a65039cfed39ae3a6da153d821dc991` |
| `scenarios/token-lifecycle/refresh/public-client-rotation-and-replay.yaml` | `50336436c2784a82c2ed04d7c18880b762baa4594f5ebd42a889d57c78c3a117` |
| `runner/src/matchers.ts` | `826c30fab5853fbe84a74218339461389e53a25ec003cfea5e7d967eb69526aa` |
| `runner/src/normalize.ts` | `e5ff98c7aecad5e5729bb6fd5d0e10559342081f84a376a55f59fbbebf2f0c1c` |
| `runner/src/compare.ts` | `2d12cf79b402a380ad5fbac649ae487979b382041e180a10e5e30c3110397567` |

SUT `src/` tree digests (`find src -type f ! -path '*/__pycache__/*' | LC_ALL=C sort | xargs sha256sum | sha256sum`), verified identical between local checkouts at the commits above and the prebuilt `lane-box` binaries/venvs used for these runs:

- `rust-oauth2-server` (`d63ffc64d50947c6db1eb40d4425ec67d7419f8f`): `6bbfb8fa30b7b1dbb9bfba85e94fc0f268b601a5174bd1b7d3ba013658f11433`
- `python-oauth2-server` (`a794e7e179930075ae02d38cebadcb5e81293507`): `fd220bb100f7c7c267f1fb6fb3f9660adf99e670d8c441ea59c2b3fae4fb6e5f`

## Reproduction commands (executed off-box on `lane-box`, port `8080`)

Unmodified canonical `examples/seed.yaml` was mounted for every run; each run
used a fresh in-memory/ephemeral SUT instance started in conformance mode.

Rust (`target/debug/rust_oauth2_server`, readiness `GET /health`):

```sh
OAUTH2_CONFORMANCE_MODE=1 \
  OAUTH2_CONFORMANCE_SEED=<contract>/examples/seed.yaml \
  OAUTH2_ENV=test OAUTH2_DATABASE_URL=sqlite::memory: \
  OAUTH2_JWT_SECRET=<test-secret> \
  OAUTH2_SERVER_HOST=127.0.0.1 OAUTH2_SERVER_PORT=8080 \
  OAUTH2_GOOGLE_CLIENT_ID=conformance-dummy-client \
  OAUTH2_GOOGLE_CLIENT_SECRET=conformance-dummy-secret \
  target/debug/rust_oauth2_server
```

Python (`uv run python -m oauth2_server`, readiness `GET /ready`):

```sh
OAUTH2_CONFORMANCE_MODE=1 \
  OAUTH2_CONFORMANCE_SEED=<contract>/examples/seed.yaml \
  OAUTH2_ENV=test OAUTH2_HOST=127.0.0.1 OAUTH2_PORT=8080 \
  OAUTH2_PUBLIC_URL=http://localhost:8080 \
  OAUTH2_JWT_SECRET=<test-secret> \
  OAUTH2_GOOGLE_CLIENT_ID=conformance-dummy-client \
  OAUTH2_GOOGLE_CLIENT_SECRET=conformance-dummy-secret \
  uv run python -m oauth2_server
```

Runner invocations (from `<contract>/runner`):

```sh
pnpm conformance run --base-url http://localhost:8080 \
  --scenarios ../scenarios --requirements ../requirements \
  --profile token-lifecycle --implementation <rust|python>-oauth2-server \
  --report <out>/<rust|python>-public-refresh-only.json \
  --only RFC9700-2.2.2-public-refresh-rotated-or-bound

pnpm conformance run --base-url http://localhost:8080 \
  --scenarios ../scenarios --requirements ../requirements \
  --profile token-lifecycle --implementation <rust|python>-oauth2-server \
  --report <out>/<rust|python>-token-lifecycle.json
```
