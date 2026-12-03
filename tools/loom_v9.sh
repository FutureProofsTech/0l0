#!/usr/bin/env bash
# Loom model check for the v9 chain serial-matrix cache.
set -eu
RUSTFLAGS="--cfg loom" cargo test --manifest-path sq-chain/Cargo.toml --lib loom_tests -- --nocapture
