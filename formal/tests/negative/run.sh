#!/usr/bin/env bash
set -euo pipefail
if [ -d "$HOME/.elan/bin" ]; then export PATH="$HOME/.elan/bin:$PATH"; fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
formal="$(cd "$here/../.." && pwd)"
cd "$formal"
lake build OAuth2Formal >/dev/null
mapfile -t files < <(find tests/negative -type f -name '*.lean' | sort)
if [ "${#files[@]}" -eq 0 ]; then echo "FAIL: no mutant .lean files found"; exit 1; fi
# RedirectMutants.lean carries #print axioms for its 5 witness theorems.
expected_reports=5
for f in "${files[@]}"; do
  echo "==> checking mutant $f"
  log="$(lake env lean "$f")"
  echo "$log"
  if [ "$f" = "tests/negative/RedirectMutants.lean" ]; then
    count=$(printf '%s' "$log" | grep -oE 'does not depend on any axioms|depends on axioms:' | wc -l)
    if [ "$count" -ne "$expected_reports" ]; then
      echo "FAIL: expected $expected_reports axiom reports in $f, got $count"; exit 1
    fi
    if printf '%s' "$log" | grep -qE '\bsorryAx\b'; then echo "FAIL: sorryAx in $f"; exit 1; fi
    bad=0
    while IFS= read -r -d '' block; do
      axys="$(echo "$block" | tr -d '\n' | sed -E 's/.*\[([^]]*)\].*/\1/' | tr ',' ' ')"
      for a in $axys; do
        case "$a" in propext|Classical.choice|Quot.sound) ;; *) echo "FAIL: unexpected axiom '$a' in $f"; bad=1;; esac
      done
    done < <(printf '%s' "$log" | perl -0ne 'while (/depends on axioms:\s*\[([^\]]*)\]/gs) { print "$1\0" }')
    [ "$bad" -eq 0 ] || exit 1
    echo "PASS: $f (axiom-audited, $expected_reports reports)"
  else
    echo "PASS: $f"
  fi
done
echo "PASS: all negative mutants (${#files[@]} files)"
