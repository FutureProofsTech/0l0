#!/usr/bin/env bash
# Run the active workspace with the qualified Ferrocene toolchain.
# Ferrocene is a paid, authenticated toolchain; the manifest is in
# formal/ferrocene/criticalup.toml.
set -eu
if ! command -v criticalup >/dev/null 2>&1; then
  echo "BLOCKED ferrocene: criticalup not installed (paid toolchain)"
  exit 2
fi
(cd formal/ferrocene && criticalup run --strict cargo test --locked)
