#!/usr/bin/env bash
# Collect committed port reports and refreshed conformance.yaml snapshots.
#
# Read-only GitHub calls with the caller's `gh` auth. Not run by contract CI.
# Usage: scripts/collect-port-reports.sh [contract-root]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNNER="$ROOT/runner"
REPOS=(
  rust-oauth2-server
  python-oauth2-server
  typescript-oauth2-server
  go-oauth2-server
)

for tool in gh jq base64; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/port-reports.XXXXXX")"
echo "collector workspace: $WORK"

fetch_file() {
  # fetch_file <repo> <path> <ref> <destination>
  local repo="$1" url_path="$2" ref="$3" dest="$4"
  local payload
  payload="$(gh api "repos/ianlintner/$repo/contents/$url_path?ref=$ref" --jq .content)" \
    || { echo "ERROR: failed to fetch $repo/$url_path@$ref" >&2; return 1; }
  printf '%s' "$payload" | base64 -d > "$dest"
}

# List successful main push runs of the CI workflow, newest first, with their
# head SHA and URL, one `run_id	head_sha	html_url` record per line. `--paginate`
# exhausts every page (not just the first 30 runs) so a qualifying run far back
# in history is still found.
list_successful_main_runs() {
  local repo="$1" workflow_id="$2"
  gh api --paginate "repos/ianlintner/$repo/actions/workflows/$workflow_id/runs?branch=main&status=success&event=push&per_page=100" \
    --jq '.workflow_runs[] | [.id, .head_sha, .html_url] | @tsv' \
    || { echo "ERROR: failed to list runs for $repo" >&2; return 1; }
}

# Echo the run_id (only) of the first run in the piped list that has a live
# `conformance-report` artifact. Returns 0 with empty output when scoped runs
# exist but none carry the artifact; returns non-zero on an API error.
select_run_with_artifact() {
  local repo="$1"
  local candidate sha url artifact_ids
  while IFS=$'	' read -r candidate sha url; do
    [[ -n "$candidate" ]] || continue
    # `--paginate` walks all artifact pages; the default page size can hide a
    # matching artifact on page two, which would be misread as "missing".
    artifact_ids="$(gh api --paginate "repos/ianlintner/$repo/actions/runs/$candidate/artifacts?per_page=100" \
      --jq '.artifacts[] | select(.name == "conformance-report" and .expired == false) | .id')" \
      || { echo "ERROR: failed to list artifacts for run $candidate of $repo" >&2; return 1; }
    if [[ -n "$artifact_ids" ]]; then
      printf '%s\t%s\t%s\n' "$candidate" "$sha" "$url"
      return 0
    fi
  done
  return 0
}

# Write a claims-only run.json + conformance.yaml snapshot refreshed from main,
# for a repo with no qualifying conformance-report artifact (or no CI workflow).
# This keeps the manifest snapshot fresh without any measured results, so
# refresh-ports has a complete input (conformance.yaml + run.json) and never
# exits ENOENT on a repo that lacks an artifact.
write_claims_only() {
  local repo="$1" target="$2"
  local main_sha
  main_sha="$(gh api "repos/ianlintner/$repo/commits/main" --jq .sha)" \
    || { echo "ERROR: failed to read main head for $repo" >&2; return 1; }
  fetch_file "$repo" conformance.yaml "$main_sha" "$target/conformance.yaml" || return 1
  printf '{"head_sha":"%s","repository":"ianlintner/%s","run_id":null,"run_url":null}\n' \
    "$main_sha" "$repo" > "$target/run.json"
}

for repo in "${REPOS[@]}"; do
  target="$WORK/ianlintner/$repo"
  mkdir -p "$target/reports"

  workflow_id="$(gh api "repos/ianlintner/$repo/actions/workflows" \
    --jq '.workflows[] | select(.path == ".github/workflows/ci.yml") | .id' | head -n 1)" \
    || { echo "ERROR: failed to list workflows for $repo" >&2; exit 1; }
  if [[ -z "$workflow_id" ]]; then
    # No CI workflow still gets a claims-only manifest snapshot from main, so a
    # later refresh has a complete input rather than failing on a missing file.
    write_claims_only "$repo" "$target" || exit 1
    echo "missing: $repo (no CI workflow)"
    continue
  fi

  # Drain the full run list BEFORE selecting, so `select_run_with_artifact` can
  # stop early without SIGPIPE-ing a still-writing `gh --paginate` producer
  # (which would make the pipeline fail under `set -o pipefail`). Reading into a
  # temp file also keeps a genuine "no artifact" outcome (empty selection) apart
  # from an API/transport failure (non-zero `list_successful_main_runs`).
  runs_file="$WORK/$repo.runs.tsv"
  list_successful_main_runs "$repo" "$workflow_id" > "$runs_file" \
    || { echo "ERROR: aborting, collection for $repo failed" >&2; exit 1; }
  selected="$(select_run_with_artifact "$repo" < "$runs_file")" \
    || { echo "ERROR: aborting, collection for $repo failed" >&2; exit 1; }

  run_id=""
  head_sha=""
  run_url=""
  if [[ -n "$selected" ]]; then
    IFS=$'\t' read -r run_id head_sha run_url <<< "$selected"
  fi

  if [[ -n "$run_id" ]]; then
    gh run download "$run_id" -n conformance-report -D "$target/reports" --repo "ianlintner/$repo" >/dev/null \
      || { echo "ERROR: gh run download $run_id failed for $repo" >&2; exit 1; }
    for artifact in "$target"/reports/conformance-*.json; do
      [[ -e "$artifact" ]] || continue
      profile="${artifact##*/conformance-}"
      mv "$artifact" "$target/reports/$profile"
    done
    fetch_file "$repo" conformance.yaml "$head_sha" "$target/conformance.yaml" || exit 1
    printf '{"head_sha":"%s","repository":"ianlintner/%s","run_id":%s,"run_url":"%s"}\n' \
      "$head_sha" "$repo" "$run_id" "$run_url" > "$target/run.json"
    echo "collected: $repo run=$run_id head=$head_sha"
  else
    write_claims_only "$repo" "$target" || exit 1
    echo "missing: $repo (no successful main push run with a conformance-report artifact)"
  fi
done

(
  cd "$RUNNER"
  # refresh-ports writes docs/ports/*.yaml, docs/reports/<impl>/*.json and the
  # per-implementation SOURCE.md provenance, using the validated manifest names.
  pnpm conformance refresh-ports --from "$WORK" --root "$ROOT"
)

(
  cd "$RUNNER"
  pnpm conformance status --root "$ROOT"
)
