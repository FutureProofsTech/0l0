#!/usr/bin/env bash
# Strict v9 gate check. The gates themselves are default attributes:
#   sq-pq-core/src/lib.rs  full strict set (no_std/no_alloc core)
#   sq-pq/src/v9/mod.rs    full strict set (std/alloc v9 facade)
#   sq-chain/src/v9.rs     full strict set minus std/alloc isolation
#                          (the ledger crate is std by design)
# Frozen v8 modules are outside this gate by policy (docs/v9-only.md).
set -u
status=0
cargo clippy --lib --locked --message-format=short || status=$?
cargo clippy --manifest-path sq-pq-core/Cargo.toml --lib --locked --message-format=short || status=$?
cargo clippy --manifest-path sq-chain/Cargo.toml --lib --locked --message-format=short || status=$?
exit "$status"
