#!/usr/bin/env bash
# Mutation gate for the live v9 tx/ledger/wallet modules.
set -eu
JOBS="${MUTANTS_JOBS:-4}"
cargo mutants --manifest-path sq-chain/Cargo.toml --file src/tx_v9.rs \
  --test-package sq-chain --cargo-test-arg=--lib --cargo-test-arg=--test=v9_live \
  --jobs "$JOBS" --timeout 120 --build-timeout 240
cargo mutants --manifest-path sq-chain/Cargo.toml --file src/ledger_v9.rs \
  --test-package sq-chain --cargo-test-arg=--lib \
  --jobs "$JOBS" --timeout 120 --build-timeout 240
cargo mutants --manifest-path sq-chain/Cargo.toml --file src/wallet_v9.rs \
  --test-package sq-chain --cargo-test-arg=--lib \
  --jobs "$JOBS" --timeout 120 --build-timeout 240
