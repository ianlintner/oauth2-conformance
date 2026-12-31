#!/usr/bin/env bash
# Reproducible Lean 4 formal gate for oauth2-conformance.
#
# Run from anywhere; the script locates the repo root from its own path.
# Fails fast (set -euo pipefail). Every check prints a PASS line.
set -euo pipefail

if [ -d "$HOME/.elan/bin" ]; then
  export PATH="$HOME/.elan/bin:$PATH"
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
formal="$(cd "$here/.." && pwd)"
repo="$(cd "$formal/.." && pwd)"

echo "==> toolchain"
cd "$formal"
lean --version
lake --version
echo "PASS: toolchain resolved"

echo "==> .gitignore contains formal/.lake/"
if ! grep -qx 'formal/\.lake/' "$repo/.gitignore"; then
  echo "FAIL: .gitignore missing formal/.lake/"
  exit 1
fi
echo "PASS: .gitignore entry present"

echo "==> forbidden-word scan and file hygiene"
forbidden_hits=0
for f in "$formal"/OAuth2Formal/*.lean "$formal"/Main.lean; do
  if [ ! -e "$f" ]; then continue; fi
  rel="${f#$repo/}"
  for word in sorry admit native_decide unsafe implemented_by extern; do
    if grep -nE "(^|[^A-Za-z0-9_])${word}([^A-Za-z0-9_]|$)" "$f" >/dev/null 2>&1; then
      echo "FAIL: forbidden word '$word' in $rel"
      forbidden_hits=1
    fi
  done
  if grep -nE '^\s*(private\s+|protected\s+)?axiom\b' "$f" >/dev/null 2>&1; then
    echo "FAIL: axiom declaration in $rel"
    forbidden_hits=1
  fi
  if ! grep -qE '^\s*set_option autoImplicit false' "$f"; then
    echo "FAIL: $rel missing 'set_option autoImplicit false'"
    forbidden_hits=1
  fi
  lines=$(wc -l < "$f")
  if [ "$lines" -gt 400 ]; then
    echo "FAIL: $rel has $lines lines (> 400)"
    forbidden_hits=1
  fi
done
if [ "$forbidden_hits" -ne 0 ]; then
  echo "FAIL: forbidden-word/hygiene gate"
  exit 1
fi
echo "PASS: forbidden-word scan and hygiene"

echo "==> lake build OAuth2Formal"
cd "$formal"
lake build OAuth2Formal
echo "PASS: lake build OAuth2Formal"

echo "==> axiom audit"
audit_log="$(lake env lean tests/AxiomAudit.lean)"
echo "$audit_log"
# Every reported axiom set must be a subset of the Lean standard axioms.
# #print axioms may wrap across lines, so scan the whole log for
# `depends on axioms: [...]` blocks instead of parsing line by line.
if echo "$audit_log" | grep -q "does not depend on any axioms"; then
  echo "PASS: at least one theorem depends on no axioms"
fi
bad=0
while IFS= read -r -d '' block; do
  axys="$(echo "$block" | tr -d '\n' | sed -E 's/.*\[([^]]*)\].*/\1/' | tr ',' ' ')"
  for a in $axys; do
    case "$a" in
      propext|Classical.choice|Quot.sound) ;;
      *) echo "FAIL: unexpected axiom '$a' in axiom block: $block"; bad=1 ;;
    esac
  done
done < <(printf '%s' "$audit_log" | perl -0ne 'while (/depends on axioms:\s*\[([^\]]*)\]/gs) { print "$1\0" }')
if [ "$bad" -ne 0 ]; then
  echo "FAIL: axiom audit"
  exit 1
fi
echo "PASS: axiom audit (only standard axioms)"

echo "==> negative mutants"
bash "$formal/tests/negative/run.sh"
echo "PASS: negative mutants"

echo "==> ci.sh complete: ALL CHECKS PASSED"
