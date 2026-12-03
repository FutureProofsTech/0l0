// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! v9: 128-bit-PQ MLWE engine (square 20×20, noisy commitments).
//!
//! This module is the v9 rebuild in progress; v8 remains the live wire.
//! See `docs/v9-mlwe.md` for the frozen parameters and security table.

// No_std/no-alloc v9 core modules (physical source in `sq-pq-core`).
pub use sq_pq_core::v9::{commit, proof, prover, ring, verifier};

pub mod mixed;
pub mod transfer;
