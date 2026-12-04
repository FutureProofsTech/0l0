#!/usr/bin/env bash
# Run every formal/tooling gate that is available in this environment.
set -u
status=0
run() {
  echo "== $*"
  "$@" || status=$?
}
run ./tools/kani_v9.sh
run ./tools/smt_v9.sh
run ./tools/aorai_v9.sh
run ./tools/loom_v9.sh
run ./tools/dudect_v9.sh 10000
run ./tools/creusot_v9.sh
run ./tools/asm_v9.sh
run ./tools/ferrocene_v9.sh
exit "$status"
