#!/usr/bin/env bash
set -euo pipefail
if [ -d "$HOME/.elan/bin" ]; then export PATH="$HOME/.elan/bin:$PATH"; fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
formal="$(cd "$here/.." && pwd)"
repo="$(cd "$formal/.." && pwd)"
echo "==> toolchain"; cd "$formal"; lean --version; lake --version; echo "PASS: toolchain resolved"
echo "==> .gitignore contains formal/.lake/"
grep -qx 'formal/\.lake/' "$repo/.gitignore" || { echo "FAIL: .gitignore missing formal/.lake/"; exit 1; }
echo "PASS: .gitignore entry present"
echo "==> forbidden-word scan and file hygiene (recursive)"
# Collect every .lean under OAuth2Formal/, plus root umbrella and Main.lean if present.
mapfile -t scan_files < <(find "$formal/OAuth2Formal" -type f -name '*.lean' | sort)
if [ -f "$formal/OAuth2Formal.lean" ]; then scan_files+=("$formal/OAuth2Formal.lean"); fi
if [ -f "$formal/Main.lean" ]; then scan_files+=("$formal/Main.lean"); fi
if [ "${#scan_files[@]}" -eq 0 ]; then echo "FAIL: no .lean files found to scan"; exit 1; fi
bad=0
for f in "${scan_files[@]}"; do
  rel="${f#$repo/}"
  for word in sorry admit native_decide unsafe implemented_by extern; do
    if grep -nE "(^|[^A-Za-z0-9_])${word}([^A-Za-z0-9_]|$)" "$f" >/dev/null 2>&1; then
      echo "FAIL: forbidden word '$word' in $rel"; bad=1
    fi
  done
  # Whole-word `axiom` anywhere (declaration or comment), not just line-start.
  if grep -nE '(^|[^A-Za-z0-9_])axiom([^A-Za-z0-9_]|$)' "$f" >/dev/null 2>&1; then
    echo "FAIL: axiom text in $rel"; bad=1
  fi
  # autoImplicit + line cap apply to library files (OAuth2Formal/**) and Main.lean.
  case "$rel" in
    formal/OAuth2Formal/*|formal/Main.lean)
      if ! grep -qE '^[[:space:]]*set_option autoImplicit false' "$f"; then
        echo "FAIL: $rel missing 'set_option autoImplicit false'"; bad=1
      fi
      lines=$(wc -l < "$f")
      if [ "$lines" -gt 400 ]; then echo "FAIL: $rel has $lines lines (> 400)"; bad=1; fi
      ;;
  esac
done
[ "$bad" -eq 0 ] || { echo "FAIL: forbidden-word/hygiene gate"; exit 1; }
echo "PASS: forbidden-word scan and hygiene (${#scan_files[@]} files)"
echo "==> lake build OAuth2Formal"; cd "$formal"; lake build OAuth2Formal; echo "PASS: lake build OAuth2Formal"
echo "==> axiom audit (fail-closed: exactly 16 reports)"
audit_log="$(lake env lean tests/AxiomAudit.lean)"
echo "$audit_log"
report_count=$(printf '%s' "$audit_log" | grep -oE 'does not depend on any axioms|depends on axioms:' | wc -l)
if [ "$report_count" -ne 16 ]; then echo "FAIL: expected 16 axiom reports, got $report_count"; exit 1; fi
# Reject any axiom token outside the standard set (scan whole log).
if printf '%s' "$audit_log" | grep -oE '\b(propext|Classical\.choice|Quot\.sound|sorryAx|[A-Za-z_][A-Za-z0-9_]*)\b' >/dev/null; then :; fi
bad=0
while IFS= read -r -d '' block; do
  axys="$(echo "$block" | tr -d '\n' | sed -E 's/.*\[([^]]*)\].*/\1/' | tr ',' ' ')"
  for a in $axys; do
    case "$a" in propext|Classical.choice|Quot.sound) ;; *) echo "FAIL: unexpected axiom '$a'"; bad=1;; esac
  done
done < <(printf '%s' "$audit_log" | perl -0ne 'while (/depends on axioms:\s*\[([^\]]*)\]/gs) { print "$1\0" }')
# Also catch a stray sorryAx/custom axiom named outside a bracket block.
if printf '%s' "$audit_log" | grep -qE '\bsorryAx\b'; then echo "FAIL: sorryAx in axiom audit"; exit 1; fi
[ "$bad" -eq 0 ] || { echo "FAIL: axiom audit"; exit 1; }
echo "PASS: axiom audit (16 reports, only standard axioms)"
echo "==> negative mutants"; bash "$formal/tests/negative/run.sh"; echo "PASS: negative mutants"
echo "==> ci.sh complete: ALL CHECKS PASSED"
