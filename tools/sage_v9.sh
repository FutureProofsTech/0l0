#!/usr/bin/env bash
# Sage certification run for the Path-A identities.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SAGE_BIN="${SAGE_BIN:-/home/workstation/miniforge3/envs/sage/bin/sage}"
if [ ! -x "$SAGE_BIN" ]; then
  if command -v sage >/dev/null 2>&1; then
    SAGE_BIN="$(command -v sage)"
  else
    echo "BLOCKED sage: not installed"
    exit 2
  fi
fi
cd "$ROOT"
PATH="$(dirname "$SAGE_BIN"):$PATH" "$SAGE_BIN" formal/sage/range_identity.sage
