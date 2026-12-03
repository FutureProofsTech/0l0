#!/usr/bin/env bash
# Dudect-style smoke test for v9 output verification.
set -eu
cargo run --release --locked --example dudect_v9 -- "${1:-2000}"
