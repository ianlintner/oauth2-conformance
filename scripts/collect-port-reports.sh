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
  local repo="$1" path="$2" ref="$3" dest="$4"
  local payload
  payload="$(gh api "repos/ianlintner/$repo/contents/$path?ref=$ref" --jq .content)"
  printf '%s' "$payload" | base64 -d > "$dest"
}

for repo in "${REPOS[@]}"; do
  target="$WORK/ianlintner/$repo"
  mkdir -p "$target/reports"

  workflow_id="$(gh api "repos/ianlintner/$repo/actions/workflows" \
    --jq '.workflows[] | select(.path == ".github/workflows/ci.yml") | .id' | head -n 1)"
  if [[ -z "$workflow_id" ]]; then
    echo "missing: $repo (no CI workflow)"
    continue
  fi

  run_id=""
  head_sha=""
  run_url=""
  while IFS=$'\t' read -r candidate sha url; do
    [[ -n "$candidate" ]] || continue
    if gh api "repos/ianlintner/$repo/actions/runs/$candidate/artifacts" \
        --jq '.artifacts[] | select(.name == "conformance-report" and .expired == false) | .id' \
        | grep -q .; then
      run_id="$candidate"
      head_sha="$sha"
      run_url="$url"
      break
    fi
  done < <(gh api "repos/ianlintner/$repo/actions/workflows/$workflow_id/runs?branch=main&status=success&event=push&per_page=30" \
    --jq '.workflow_runs[] | [.id, .head_sha, .html_url] | @tsv')

  if [[ -n "$run_id" ]]; then
    gh run download "$run_id" -n conformance-report -D "$target/reports" --repo "ianlintner/$repo" >/dev/null
    for artifact in "$target"/reports/conformance-*.json; do
      [[ -e "$artifact" ]] || continue
      profile="${artifact##*/conformance-}"
      mv "$artifact" "$target/reports/$profile"
    done
    fetch_file "$repo" conformance.yaml "$head_sha" "$target/conformance.yaml"
    printf '{"head_sha":"%s","repository":"ianlintner/%s","run_id":%s,"run_url":"%s"}\n' \
      "$head_sha" "$repo" "$run_id" "$run_url" > "$target/run.json"
    echo "collected: $repo run=$run_id head=$head_sha"
  else
    main_sha="$(gh api "repos/ianlintner/$repo/commits/main" --jq .sha)"
    fetch_file "$repo" conformance.yaml "$main_sha" "$target/conformance.yaml"
    printf '{"head_sha":"%s","repository":"ianlintner/%s","run_id":null,"run_url":null}\n' \
      "$main_sha" "$repo" > "$target/run.json"
    echo "missing: $repo (no successful main push run with a conformance-report artifact)"
  fi
done

(
  cd "$RUNNER"
  pnpm conformance refresh-ports --from "$WORK" --root "$ROOT"
)

# Provenance: one small SOURCE.md per implementation, rewritten by the collector.
for repo in "${REPOS[@]}"; do
  target="$WORK/ianlintner/$repo"
  impl="$(sed -n 's/^implementation: *//p' "$target/conformance.yaml" | head -n 1)"
  [[ -n "$impl" ]] || continue
  sha="$(jq -r .head_sha "$target/run.json")"
  url="$(jq -r '.run_url // "none"' "$target/run.json")"
  source_dir="$ROOT/docs/reports/$impl"
  mkdir -p "$source_dir"
  {
    echo "# Report provenance for \`$impl\`"
    echo
    echo "Source repository: https://github.com/ianlintner/$repo"
    echo "Run: $url"
    echo "Head SHA: \`$sha\`"
    echo
    if [[ "$url" == "none" ]]; then
      echo "No successful \`main\` push run with a \`conformance-report\` artifact was found at collection time. The manifest snapshot below is claims-only, refreshed from \`conformance.yaml\` on \`main\`."
    else
      echo "| Report file | Source run | Head SHA |"
      echo "|---|---|---|"
      for report in "$target"/reports/*.json; do
        [[ -e "$report" ]] || continue
        echo "| \`${report##*/}\` | $url | \`$sha\` |"
      done
    fi
  } > "$source_dir/SOURCE.md"
done

(
  cd "$RUNNER"
  pnpm conformance status --root "$ROOT"
)
