# operations coverage (contract v0.6)

Scenarios live in `scenarios/operations/` and are partitioned into `runtime/`,
`social-login/` and `persistence/`. Requirements live in
`requirements/operations-runtime.yaml` and
`requirements/operations-persistence.yaml`; invariants in
`invariants/operations.yaml`; the normative clauses in
[`operations-profile.md`](operations-profile.md). This is the contract-side
validation record for the whole operations tree; `admin-api` is out of cut.

## Reference runs and results

| SUT | SHA | Command (from `runner/`) | Result |
|---|---|---|---|
| Rust reference | `e75b4cb23bcf5aa4751c4687a96a080ad261364c` (`origin/main`, built in a throwaway worktree) | `mise exec node@26.8.2 -- pnpm conformance run --base-url http://127.0.0.1:18083 --scenarios ../scenarios/operations --profile operations --implementation rust-oauth2-server --sut-config <scratch>/ops-ticket5-sut.yaml --report <scratch>/ops-rust.json` | 27 executed, **15 pass, 0 fail, 12 deferred** (`verdict=pass`) |
| Python port | `21e7cffa8ce1034227bb49b29f5a9742a172d20a` (`origin/main`, throwaway worktree) | same with `--base-url http://127.0.0.1:18087` and `--scenarios ../scenarios/operations/{runtime,social-login}` (separate reports) | runtime 10: 8 pass, 1 fail, 1 deferred; social-login 8: 6 pass, 2 deferred |

The harness config supplies the portable Prometheus metric families/labels from
`reference/rust-operations-metrics.yaml` (same family names in Python),
`mockIdp.origin: http://127.0.0.1:8098`, instances a/b on 18083/18085 and
`restart.command: examples/restart-rust.sh`. The Rust binary must be started
from a directory **without** `application.conf`: with that file present, Rust
uses HOCON provider stubs and an unconfigured `github` answers
`invalid_configuration` instead of `provider_not_configured`
(see [`reference/social-login-harness.md`](../reference/social-login-harness.md)).
Seed and secrets were test-only values supplied through the environment;
`examples/seed.yaml` was passed via `OAUTH2_CONFORMANCE_SEED`.

## Scenario inventory

Every scenario maps one requirement; `provisional` in the coverage report means
the scenario is still `draft`. "not run" for Python means the port does not
claim `operations` and does not advertise `restart`/`multi-instance`, so those
scenarios are outside its SUT interface (see its `conformance.yaml`).

| Requirement (level) | Scenario | Status | Rust | Python |
|---|---|---|---|---|
| OPS-5.1-code-single-use-across-replicas (MUST) | persistence/code-single-use-across-replicas | draft | DEFER — control token not accepted on instance b | not run |
| OPS-5.1-code-used-survives-restart (MUST) | persistence/code-used-survives-restart | draft | DEFER — no persisted-state control after restart | not run |
| OPS-5.2-refresh-rotation-across-replicas (SHOULD) | persistence/refresh-rotation-across-replicas | draft | DEFER — rotated token rejected on b | not run |
| OPS-5.2-refresh-reuse-revokes-family-across-replicas (SHOULD) | persistence/refresh-reuse-revokes-family-across-replicas | draft | DEFER — family control still active on b | not run |
| OPS-5.3-revocation-across-replicas (MUST) | persistence/revocation-across-replicas | draft | DEFER — revoked token still active on b | not run |
| OPS-5.4-dpop-replay-across-replicas (SHOULD) | persistence/dpop-replay-across-replicas | draft | DEFER — replay accepted on b | not run |
| OPS-5.4-dpop-replay-survives-restart (SHOULD) | persistence/dpop-replay-survives-restart | draft | DEFER — replay accepted after restart | not run |
| OPS-5.5-par-request-uri-single-use-across-replicas (SHOULD) | persistence/par-request-uri-single-use-across-replicas | draft | DEFER — one-shot request_uri accepted on b | not run |
| OPS-5.5-device-code-single-use-across-replicas (MAY) | persistence/device-code-single-use-across-replicas | draft | DEFER — device code not shared across replicas | not run |
| OPS-3.1-health-200-no-auth (MUST) | runtime/health-200-no-auth | stable | PASS | PASS |
| OPS-3.2-ready-200-database-ok (MUST) | runtime/ready-200-database-ok | stable | PASS | PASS |
| OPS-3.2-ready-503-when-storage-unhealthy (MUST) | runtime/ready-503-when-storage-unhealthy | draft | DEFER — 404 from `/conformance/storage-fault` | DEFER — same missing endpoint |
| OPS-3.2-ready-conformance-detail (MAY) | runtime/ready-conformance-detail | stable | PASS | **FAIL** — `ready.conformance.signing_key_ids` is `[]` |
| OPS-3.2-ready-conformance-detail-no-secrets (MUST NOT) | runtime/ready-conformance-detail-no-secrets | stable | PASS | PASS |
| OPS-3.3-metrics-prometheus-text-format (MUST) | runtime/metrics-prometheus-text-format | stable | PASS | PASS |
| OPS-3.3-metrics-request-counter-status-class (MUST) | runtime/metrics-request-counter-status-class | stable | PASS | PASS |
| OPS-3.3-metrics-duration-histogram (MUST) | runtime/metrics-duration-histogram | stable | PASS | PASS |
| OPS-3.3-metrics-failed-authentications-counter (MUST) | runtime/metrics-failed-authentications-counter | stable | PASS | PASS |
| OPS-3.4-event-ingest-health-endpoint (MAY) | runtime/events-health-endpoint | stable | PASS | PASS |
| OPS-4.1-provider-not-configured (MUST) | social-login/provider-not-configured | stable | PASS | PASS |
| OPS-4.1-provider-base-url-configurable (SHOULD) | social-login/callback-success-with-mock-idp | draft | DEFER — login redirects to hard-coded Google URL | DEFER — same |
| OPS-4.2-login-redirect-state (MUST) | social-login/login-redirect-state | stable | PASS | PASS |
| OPS-4.2-callback-state-missing-access-denied (MUST) | social-login/callback-state-missing-access-denied | stable | PASS | PASS |
| OPS-4.2-callback-state-mismatch-access-denied (MUST) | social-login/callback-state-mismatch-access-denied | stable | PASS | PASS |
| OPS-4.3-callback-provider-mismatch-invalid-request (MUST) | social-login/callback-provider-mismatch-invalid-request | stable | PASS | PASS |
| OPS-4.3-callback-unsupported-provider-invalid-request (MUST) | social-login/callback-unsupported-provider-invalid-request | stable | PASS | PASS |
| OPS-4.4-post-login-redirect-validated (MUST) | social-login/post-login-redirect-validated | draft | DEFER — `unsafe_return_to` is unbound | DEFER — same |

Coverage: `pnpm conformance coverage ... --profile operations` reports
15/27 requirements covered by `stable` scenarios (55.6%; the CI gate floors
this to `--min 55`). [`STATUS.md`](STATUS.md) reports 15 stable /
0 `reference-deviation` / 12 draft scenarios and 13 of 18 MUST requirements
covered (72%). No clause was weakened: no scenario was promoted without a Rust
pass, and no `reference-deviation` was needed (there was no stable-scenario
failure on Rust).

## Documented residual (owner decision required)

Epic C-06 asks for 0 drafts; **12 drafts remain**, all with a named capability
gap. They are not contract deviations — the clauses describe required SUT
behavior, and the reference SUT at `e75b4cb` lacks the capability.

| Gap | Drafts | Where the fix belongs |
|---|---|---|
| No shared durable store / replay cache: conformance mode refuses any `OAUTH2_DATABASE_URL` other than `sqlite::memory:` | 9 persistence scenarios | Rust R-06 (and the other ports) must run conformance mode against a disposable shared store before these can pass. |
| No `/conformance/storage-fault` endpoint | ready-503-when-storage-unhealthy | Rust R-06 / T-06 must implement and advertise `storage-fault` (contract §7.9; runner helper already exists). |
| Provider auth URL not configurable | callback-success-with-mock-idp | Rust R-06 / T-06 must advertise `provider-base-url-configurable` (contract §2a; runner-owned mock IdP already exists). |
| No black-box way to seed an unsafe `return_to` value | post-login-redirect-validated | Owner decision: add a contract-seedable unsafe redirect target, or accept this MUST as an explicit residual for v0.6. |

Python's `ready-conformance-detail` failure is a separate port gap (T-06): the
Python `/ready` conformance block omits signing key ids even though the Rust
reference and the normative clause require them. It does not change contract
scenario status.

## Runner extensions used (no new SUT-interface change on this card)

- `prometheus-sample` extracts metric families via the `--sut-config` `metrics`
  map (portable family/label names, fail-closed on unbound variables) — added
  in PR #43.
- `sut-restart` and `request-on-instance` drive restart and replica scenarios
  via `restart.command` / `instances` (contract §7.4/§7.5) — existing helpers.
- `storage-fault` and runner-owned `mock-idp-authorize` (contract §7.9/§7.10)
  were added in PR #46; both fail closed when the SUT does not advertise the
  capability, which is why the drafts defer rather than falsely pass.

### Cross-SUT note

Rust passes all 15 stable operations scenarios. Python passes 14 of them and
fails one (`ready-conformance-detail`); its `conformance.yaml` does not claim
`operations`, so that profile is not gated in Python CI. No port may claim
`operations` while these drafts remain deferred; milestone v0.6 closes only
when the four ports claim the profile in CI on `main`.
