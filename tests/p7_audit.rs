// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! P7 ZK audit: acceptance rate, salt discipline (integration level).
//!
//! Unit-level premises (mask bounds, shift bound, acceptance band) live in
//! `src/prover.rs`; this file measures full-proof behavior across salts.

#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

mod common;

use common::prove_ctx_hedged_ok;
use sq_pq::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::M_COLS;
use sq_pq::proof::Proof;
use sq_pq::prover::{prove_ctx_hedged, sample_witness_for};
use sq_pq::ring::Poly;
use sq_pq::verifier::verify_ctx;

/// Deployment-path context + entropy (fixed: deterministic tests).
const CTX: &[u8] = b"p7-audit-ctx-v1";
const ENTROPY: [u8; 32] = [0xE7; 32];

fn setup() -> (MatrixA, [Poly; M_COLS], Commitment, u32) {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    (a, w, y, t)
}

/// P7: full-proof success rate across 60 distinct salts.
///
/// Per-attempt accept ≈ 0.252 with 8 retries gives per-proof success
/// ≈ 0.81; over 60 proofs expect ≈ 48.6 successes (σ ≈ 3.0). Asserts
/// successes `≥ 38` (3.5σ low — flake-safe) while still catching a broken
/// sampler (which would exhaust nearly always), and requires every failure
/// to be fail-closed [`Error::SamplingExhausted`] (never a wrong proof).
#[test]
fn full_proof_success_rate() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let mut exhausted: u32 = 0;
    let mut verified: u32 = 0;
    for i in 0..60 {
        let mut salt: [u8; 32] = [0xC0; 32];
        salt[..4].copy_from_slice(&u32::try_from(i).expect("small").to_le_bytes());
        match prove_ctx_hedged(&a, &w, &y, t, &salt, CTX, &ENTROPY) {
            Ok(p) => {
                verify_ctx(&a, &y, t, &p, CTX).expect("honest verifies");
                verified += 1;
            }
            Err(Error::SamplingExhausted) => exhausted += 1,
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
    assert!(verified >= 38, "verified {verified}/60, sampler suspect");
    assert_eq!(verified + exhausted, 60);
}

/// P7: salt discipline — a working (salt, entropy) pair replays
/// identically (callers MUST rotate), distinct working salts diversify
/// the mask commitments.
#[test]
fn salt_discipline() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (_, s1): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0xA1, CTX, &ENTROPY);
    let p1: Proof = prove_ctx_hedged(&a, &w, &y, t, &s1, CTX, &ENTROPY).expect("replay");
    let p2: Proof = prove_ctx_hedged(&a, &w, &y, t, &s1, CTX, &ENTROPY).expect("replay");
    assert_eq!(p1.to_bytes(), p2.to_bytes(), "same salt must replay");
    let (_, s2): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0xA2, CTX, &ENTROPY);
    let p3: Proof = prove_ctx_hedged(&a, &w, &y, t, &s2, CTX, &ENTROPY).expect("replay");
    assert_ne!(
        p1.to_bytes(),
        p3.to_bytes(),
        "distinct salts must diversify"
    );
    verify_ctx(&a, &y, t, &p3, CTX).expect("verify");
}
