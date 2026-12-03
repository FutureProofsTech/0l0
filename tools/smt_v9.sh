#!/usr/bin/env bash
# Machine-check the Path-A unit-quadratic identity with Z3.
set -eu
for f in formal/smt/range_identity_pos.smt2 formal/smt/range_identity_neg.smt2; do
  out=$(z3 "$f")
  echo "$f: $out"
  test "$out" = "unsat"
done
python3 formal/sympy/range_identity.py
