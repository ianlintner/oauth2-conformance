#!/usr/bin/env bash
# Run every negative/mutant test file under formal/tests/negative/.
# Exits nonzero if any mutant file fails to compile (meaning the mutant did not
# prove the violation it is supposed to prove).
set -euo pipefail

if [ -d "$HOME/.elan/bin" ]; then
  export PATH="$HOME/.elan/bin:$PATH"
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
formal="$(cd "$here/../.." && pwd)"

cd "$formal"

# Make sure the library (and its olean) exists so the mutant imports resolve.
lake build OAuth2Formal >/dev/null

failed=0
for f in tests/negative/*.lean; do
  if [ -e "$f" ]; then
    echo "==> checking mutant $f"
    lake env lean "$f"
    echo "PASS: $f"
  fi
done

if [ "$failed" -ne 0 ]; then
  echo "FAIL: mutant gate"
  exit 1
fi
echo "PASS: all negative mutants"
