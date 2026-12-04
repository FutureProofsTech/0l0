#!/usr/bin/env bash
# Kani harnesses for the active v9 core, facade, and chain.
set -eu
cargo kani --manifest-path sq-pq-core/Cargo.toml
cargo kani --harness h_v9_unit_vector_exact
cargo kani --harness h_v9_proof_len_bounded
cargo kani --manifest-path sq-chain/Cargo.toml
