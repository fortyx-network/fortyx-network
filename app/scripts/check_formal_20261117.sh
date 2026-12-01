#!/usr/bin/env bash
# Machine-check the self-authored formal artefacts. NOT an audit; see
# proofs/lean/FortyxSafety.lean header for the (narrow) scope.
set -euo pipefail
cd "$(dirname "$0")/.."
LEAN="${LEAN:-$HOME/.elan/bin/lean}"
echo "== Lean: $($LEAN --version)"
if grep -nE '\bsorry\b|\badmit\b|^axiom ' proofs/lean/FortyxSafety.lean; then echo "FAIL: sorry/axiom present"; exit 1; fi
"$LEAN" proofs/lean/FortyxSafety.lean && echo "Lean: FortyxSafety.lean checked (no sorry/axiom)"
echo "== z3 (expect unsat = property holds for the encoded kernel)"
for f in proofs/*.smt2; do
  r=$(python3 -c "import z3; s=z3.Solver(); s.from_file('$f'); print(s.check())")
  echo "$f: $r"; [[ "$r" == "unsat" ]] || exit 1
done
