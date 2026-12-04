// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! `sq-pq-core`: no_std/no-alloc v9 cryptographic core.
//!
//! Contains the 20×20 MLWE ring, commitments, 8,065 B `R*` wire,
//! prover/verifier, BLAKE3 and Fiat–Shamir transcript. No heap, no
//! `std`, no unsafe. Mixed-note and transfer aggregation live in the
//! std/alloc `sq-pq` facade and `sq-chain` ledger layer.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(kani, allow(unstable_features, warnings))]
// Strict project gates (tests are exempt only for harness/std/panic needs).
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::nursery)]
#![deny(clippy::cargo)]
#![deny(clippy::alloc_instead_of_core)]
#![deny(clippy::std_instead_of_core)]
#![deny(clippy::std_instead_of_alloc)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::panic)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unreachable)]
#![deny(clippy::as_conversions)]
#![deny(clippy::cast_lossless)]
#![deny(clippy::cast_possible_truncation)]
#![deny(clippy::cast_possible_wrap)]
#![deny(clippy::float_arithmetic)]
#![deny(clippy::missing_inline_in_public_items)]
#![deny(clippy::exhaustive_structs)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::as_conversions,
        clippy::cast_lossless,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::float_arithmetic,
        clippy::std_instead_of_core,
        clippy::std_instead_of_alloc,
        clippy::alloc_instead_of_core,
        clippy::many_single_char_names
    )
)]
#![forbid(unsafe_code)]
#![cfg_attr(not(kani), deny(warnings))]
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]
#![warn(clippy::pedantic)]
#![warn(clippy::nursery)]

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
