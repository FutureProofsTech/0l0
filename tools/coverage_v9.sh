#!/usr/bin/env bash
# Coverage report for the active v9 crates (no 100% gate yet).
set -eu
cargo tarpaulin --manifest-path sq-pq-core/Cargo.toml --out Stdout --timeout 1200
cargo tarpaulin --include-files 'src/v9/*.rs' --out Stdout --timeout 1800
