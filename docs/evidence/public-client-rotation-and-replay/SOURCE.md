# Promotion evidence for `token-lifecycle.refresh.public-client-rotation-and-replay` (C-V1-PROMOTE-A/10)

This directory holds the fresh live dual-SUT conformance reports and build
provenance backing the promotion of
`token-lifecycle.refresh.public-client-rotation-and-replay` to `status: stable`.
It lives outside the collector-owned `docs/reports/<implementation>/` tree so
`refresh-ports` never deletes or overwrites it, and `docs/STATUS.md` does not
double-count these reports as pinned port snapshots (they record the runner's
default `contract: 0.1.0`).

## Reports (executed with `--sut-config sut-config.yaml`)

| Report file | SUT implementation | SUT commit | Scope | Outcome |
|---|---|---|---|---|
| `rust-public-refresh-only.json` | `rust-oauth2-server` | `d63ffc64d50947c6db1eb40d4425ec67d7419f8f` | `--only RFC9700-2.2.2-public-refresh-rotated-or-bound` | `executed=1 passed=1 failed=0 deferred=0 verdict=pass` (`steps=16`) |
| `rust-token-lifecycle.json` | `rust-oauth2-server` | `d63ffc64d50947c6db1eb40d4425ec67d7419f8f` | `--profile token-lifecycle` | `executed=38 passed=38 failed=0 deferred=0 verdict=pass` |
| `python-public-refresh-only.json` | `python-oauth2-server` | `a794e7e179930075ae02d38cebadcb5e81293507` | `--only RFC9700-2.2.2-public-refresh-rotated-or-bound` | `executed=1 passed=1 failed=0 deferred=0 verdict=pass` (`steps=16`) |
| `python-token-lifecycle.json` | `python-oauth2-server` | `a794e7e179930075ae02d38cebadcb5e81293507` | `--profile token-lifecycle` | `executed=38 passed=37 failed=0 deferred=1 verdict=pass` |

The single Python deferral is the pre-existing draft scenario
`token-lifecycle.client-auth.empty-secret-introspect-revoke`.

A live control run against Rust **without** `--sut-config` (`rust-token-lifecycle-no-optin.json`,
kept in off-box run output) returned `executed=38 passed=37 failed=0 deferred=1 verdict=pass`,
deferring only `token-lifecycle.refresh.public-client-rotation-and-replay` (`steps=0`)
because `requiresConfig: [publicRefreshRotation]` was not opted in.

## Pinned contract inputs (SHA-256)

Verified identically on the worktree and on the `lane-box` execution host:

| Artifact | SHA-256 |
|---|---|
| `examples/seed.yaml` | `956308b768e0f507c37e9906dbcebd5e6a65039cfed39ae3a6da153d821dc991` |
| `scenarios/token-lifecycle/refresh/public-client-rotation-and-replay.yaml` | `0062a29d781c2944d668cce3a7b8cc49ef3b3219f4a78431a4402dd56b977536` |
| `docs/evidence/public-client-rotation-and-replay/sut-config.yaml` | `8750b07600384ae996658e2f62df7e764a2accc59e4afacd1388897e632d7aa4` |
| `schemas/scenario.schema.json` | `75d5a30c33f180eb93e5e89a6fc27c804fe34930c8a958f37a80f884ba6b9c8e` |
| `runner/src/sut-runtime.ts` | `abe3558d49ffc511501d75639be9bb23e357a216d88de819b8e0c2f2eb02ab2e` |
| `runner/src/scenario.ts` | `420ed276187451792a3a9f7de786f835040762c9f9e2543f01262a5b60711997` |
| `runner/src/runner.ts` | `2bd7eedec6353dc2c4603fd2fdc78fa14aecb0a15ccf8f9d5d295d2fea82b8a4` |
| `runner/src/matchers.ts` | `826c30fab5853fbe84a74218339461389e53a25ec003cfea5e7d967eb69526aa` |
| `runner/src/normalize.ts` | `e5ff98c7aecad5e5729bb6fd5d0e10559342081f84a376a55f59fbbebf2f0c1c` |
| `runner/src/compare.ts` | `2d12cf79b402a380ad5fbac649ae487979b382041e180a10e5e30c3110397567` |

## Upstream SUT provenance

Both SUTs were exported directly via `git archive --format=tar.gz` from their
pinned commits, extracted into clean directories on `lane-box`, and built/synced
fresh for these runs (no prebuilt binaries reused):

### `rust-oauth2-server` (`d63ffc64d50947c6db1eb40d4425ec67d7419f8f`)

Full attestation: [`rust-build-provenance.txt`](rust-build-provenance.txt).

- `git archive` SHA-256: `d5cbf0754d312f56552fb20d15d4986288d5dd8be39d9c06b1d832d613cb6c72`
- Full repo tree SHA-256: `a1f617eb2c838229b87766a8fabcacac1bae59044272da6b15ba3200ab77361c`
- Workspace inputs SHA-256 (`Cargo.toml`, `Cargo.lock`, `src/`, `crates/`, `oauth2-ratelimit/`, `oauth2-resilience/`, `migrations/`): `c4c633324eb04d0e8f045c0657f8266bd4f659cddb904f9cd67ba750adf64406`
- Toolchain: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- Build command (clean `CARGO_TARGET_DIR`): `cargo build --locked --bin rust_oauth2_server` (exit `0`, `1m 51s`, `2026-12-26T21:08:08Z` → `2026-12-26T21:10:00Z`)
- Built binary SHA-256 (`target/debug/rust_oauth2_server`, `493141080` bytes): `ea689f15e6ad1ce6d85aec64609756e4a1834819173273be9b21b39bb39e7916`

### `python-oauth2-server` (`a794e7e179930075ae02d38cebadcb5e81293507`)

- `git archive` SHA-256: `bb1f00ebc67f4356cc568a110cdde7c3dac2b49bd5828f77a6f1eb53baff25b4`
- Full repo tree SHA-256: `58e7d79fe38c1e35c7a863313fce6e401c272eef4cb383a8893873355cd439d0`
- `src/` tree SHA-256: `fd220bb100f7c7c267f1fb6fb3f9660adf99e670d8c441ea59c2b3fae4fb6e5f`
- Environment: fresh `uv sync --frozen` from the extracted archive; launched with `uv run --frozen --no-sync python -m oauth2_server`.

## Reproduction commands (executed off-box on `lane-box`, port `8080`)

Unmodified canonical `examples/seed.yaml` was mounted for every run; each run
used a fresh in-memory/ephemeral SUT instance started in conformance mode.

```sh
pnpm conformance run --base-url http://localhost:8080 \
  --scenarios ../scenarios --requirements ../requirements \
  --profile token-lifecycle --implementation <rust|python>-oauth2-server \
  --sut-config ../docs/evidence/public-client-rotation-and-replay/sut-config.yaml \
  --report <out>/<rust|python>-public-refresh-only.json \
  --only RFC9700-2.2.2-public-refresh-rotated-or-bound

pnpm conformance run --base-url http://localhost:8080 \
  --scenarios ../scenarios --requirements ../requirements \
  --profile token-lifecycle --implementation <rust|python>-oauth2-server \
  --sut-config ../docs/evidence/public-client-rotation-and-replay/sut-config.yaml \
  --report <out>/<rust|python>-token-lifecycle.json
```
