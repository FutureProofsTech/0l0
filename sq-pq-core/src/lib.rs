// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! `sq-pq-core`: no_std/no-alloc v9 cryptographic core.
//!
//! Contains the 20×20 MLWE ring, commitments, 8,065 B `R*` wire,
//! prover/verifier, BLAKE3 and Fiat–Shamir transcript. No heap, no
//! `std`, no unsafe. Mixed-note and transfer aggregation live in the
//! std/alloc `sq-pq` facade and `sq-chain` ledger layer.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(warnings)]
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]
#![warn(clippy::pedantic)]
#![warn(clippy::nursery)]
#![allow(
    clippy::needless_range_loop,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::missing_const_for_fn,
    clippy::assertions_on_constants
)]

/// Fixed error type.
pub mod error;
/// BLAKE3 hash and XOF.
pub mod hash;
/// Frozen v9 parameters.
pub mod params_v9;
/// Fiat–Shamir transcript.
pub mod transcript;
/// v9 ring, commitment, R* proof/verify.
pub mod v9;
