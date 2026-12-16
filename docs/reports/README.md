# Committed port reports

This directory holds conformance reports ingested by `pnpm conformance status --root ..`.
The layout is `docs/reports/<implementation>/<profile>.json`; the runner reads it
recursively by default. An external `--reports <dir>` can also contain flat JSON
files. Nested reports must agree with their implementation directory.
Every JSON file is validated against `schemas/report.schema.json` before it is
used, and reports are only merged when both `implementation` and `contract`
match the port manifest pinned in `docs/ports/<implementation>.yaml`.

The runner reports failure locations and fixed reasons, not response bodies,
interpolated expectations, redirect URLs or exception text. `$hasKeyType` reports
only recognized key type names. On reload and refresh, the runner validates the
input and reconstructs a snapshot from identifiers, counts, verdict and outcomes.
It replaces free-form diagnostics, retaining only summaries such as observed key
types and the `$absent` marker. An unredacted `$absent` failure rejects the batch.
Refreshed snapshots are therefore not byte-for-byte copies of CI artifacts.

Reports are collected, not guessed: `scripts/collect-port-reports.sh` downloads
each port's latest successful `main` CI run that uploaded a `conformance-report`
artifact and writes the refreshed snapshots via `pnpm conformance refresh-ports`.
The script uses the caller's `gh` auth, makes read-only GitHub calls, and is never
run by contract CI.

Each implementation directory contains a `SOURCE.md` naming the source
repository, run URL and head SHA for its reports. Ports without such an artifact
are listed as `missing` by the collector; their manifest snapshot is still
refreshed from `conformance.yaml` on `main` (claims only, no measured results).

`docs/STATUS.md` shows `claimed (no report at pin)` when a claimed profile has no
schema-valid report whose `contract` equals the pin. That is an explicit signal
that the row is not measured, not a pass.
