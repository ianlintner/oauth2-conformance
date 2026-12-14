# Committed port reports

This directory holds conformance reports ingested by `pnpm conformance status --root ..`.
The layout is `docs/reports/<implementation>/<profile>.json`; the runner reads it
recursively by default (an explicit `--reports <dir>` overrides the default).
Every JSON file is validated against `schemas/report.schema.json` before it is
used, and reports are only merged when both `implementation` and `contract`
match the port manifest pinned in `docs/ports/<implementation>.yaml`.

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
