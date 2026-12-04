// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! `R_bin` tests: binary-relation roundtrips, bit-ness enforcement,
//! domain separation from `R*`.

// `(a, b, y, p)` is standard lattice notation; renaming would hurt audit.
#![allow(clippy::many_single_char_names)]

mod common;

use common::{prove_bin_ctx_hedged_ok, prove_ctx_hedged_ok};
use sq_pq::commit::{commit, derive_matrix, nums_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::{M_COLS, PROOF_BYTES, Q};
use sq_pq::proof::Proof;
use sq_pq::prover::{check_relation_bin, prove_bin_ctx_hedged, sample_binary_for};
use sq_pq::ring::Poly;
use sq_pq::verifier::{verify_bin_ctx, verify_ctx};

/// Deployment-path context + entropy (fixed: deterministic tests).
const CTX: &[u8] = b"rbin-ctx-v1";
const ENTROPY: [u8; 32] = [0xEB; 32];

fn setup_bin() -> (MatrixA, [Poly; M_COLS], Commitment) {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (b, y): ([Poly; M_COLS], Commitment) = sample_binary_for(&a, &[0x2B; 32]);
    assert!(check_relation_bin(&a, &b, &y));
    (a, b, y)
}

#[test]
fn bin_roundtrip() {
    let (a, b, y): (MatrixA, [Poly; M_COLS], Commitment) = setup_bin();
    let (p, _): (Proof, [u8; 32]) = prove_bin_ctx_hedged_ok(&a, &b, &y, 0xB1, CTX, &ENTROPY);
    assert_eq!(p.to_bytes().len(), PROOF_BYTES);
    verify_bin_ctx(&a, &y, &p, CTX).expect("bin verifies");
}

#[test]
fn bin_ctx_roundtrip_and_wrong_ctx() {
    let (a, b, y): (MatrixA, [Poly; M_COLS], Commitment) = setup_bin();
    let ctx: [u8; 32] = [0xC7; 32];
    let (p, _): (Proof, [u8; 32]) = prove_bin_ctx_hedged_ok(&a, &b, &y, 0xB1, &ctx, &ENTROPY);
    verify_bin_ctx(&a, &y, &p, &ctx).expect("same ctx verifies");
    let mut wrong: [u8; 32] = ctx;
    wrong[0] ^= 1;
    assert!(verify_bin_ctx(&a, &y, &p, &wrong).is_err());
}

#[test]
fn bin_and_star_never_cross_verify() {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (b, yb): ([Poly; M_COLS], Commitment) = sample_binary_for(&a, &[0x2B; 32]);
    let (w, ys, t): ([Poly; M_COLS], Commitment, u32) =
        sq_pq::prover::sample_witness_for(&a, &[22; 32]);
    let (pb, _): (Proof, [u8; 32]) = prove_bin_ctx_hedged_ok(&a, &b, &yb, 0xB1, CTX, &ENTROPY);
    let (ps, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &ys, t, 0x33, CTX, &ENTROPY);
    // `R_bin` proof under the `R*` ctx verifier.
    assert!(verify_ctx(&a, &yb, 0, &pb, CTX).is_err());
    // `R*` proof under the `R_bin` ctx verifier.
    assert!(verify_bin_ctx(&a, &ys, &ps, CTX).is_err());
}

#[test]
fn minus_one_coefficient_refused() {
    // Ternary-but-not-binary witness satisfying the linear equation must
    // still fail: the binary equation is load-bearing, not the bound.
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (mut b, _): ([Poly; M_COLS], Commitment) = sample_binary_for(&a, &[0x2B; 32]);
    b[0][0] = Q - 1; // −1: linear equation re-derived below still holds
    let y: Commitment = commit(&a, &b);
    assert!(!check_relation_bin(&a, &b, &y));
    assert_eq!(
        prove_bin_ctx_hedged(&a, &b, &y, &[7; 32], CTX, &ENTROPY),
        Err(Error::UnsatisfiedRelation)
    );
}

#[test]
fn bin_oversize_ctx_fails_closed() {
    let (a, b, y): (MatrixA, [Poly; M_COLS], Commitment) = setup_bin();
    let big: Vec<u8> = vec![7; 2049];
    // Kind pinned like the R* path (mutation-found gap class).
    assert!(matches!(
        sq_pq::prover::prove_bin_ctx_hedged(&a, &b, &y, &[7; 32], &big, &ENTROPY),
        Err(sq_pq::error::Error::TranscriptError)
    ));
    let (p, _): (Proof, [u8; 32]) = prove_bin_ctx_hedged_ok(&a, &b, &y, 0xB1, CTX, &ENTROPY);
    assert!(matches!(
        verify_bin_ctx(&a, &y, &p, &big),
        Err(sq_pq::error::Error::TranscriptError)
    ));
}

/// Boundary: exactly 2048 B of context roundtrips on the bin path.
#[test]
fn bin_max_size_ctx_roundtrips() {
    let (a, b, y): (MatrixA, [Poly; M_COLS], Commitment) = setup_bin();
    let maxed: Vec<u8> = vec![9; 2048];
    let (p, _): (Proof, [u8; 32]) = prove_bin_ctx_hedged_ok(&a, &b, &y, 0xB2, &maxed, &ENTROPY);
    verify_bin_ctx(&a, &y, &p, &maxed).expect("2048 B ctx verifies");
}

#[test]
fn bin_nums_matrix_end_to_end() {
    let a: MatrixA = nums_matrix();
    let (b, y): ([Poly; M_COLS], Commitment) = sample_binary_for(&a, &[0x2B; 32]);
    let (p, _): (Proof, [u8; 32]) = prove_bin_ctx_hedged_ok(&a, &b, &y, 0xB1, CTX, &ENTROPY);
    verify_bin_ctx(&a, &y, &p, CTX).expect("NUMS bin path verifies");
}
