// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! `R_bin` tests: binary-relation roundtrips, bit-ness enforcement,
//! domain separation from `R*`.

// `(a, b, y, p)` is standard lattice notation; renaming would hurt audit.
#![allow(clippy::many_single_char_names)]

mod common;

use common::{prove_bin_ctx_ok, prove_bin_ok, prove_ok};
use sq_pq::commit::{commit, derive_matrix, nums_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::{M_COLS, PROOF_BYTES, Q};
use sq_pq::proof::Proof;
use sq_pq::prover::{check_relation_bin, prove_bin, sample_binary_for};
use sq_pq::ring::Poly;
use sq_pq::verifier::{verify, verify_bin, verify_bin_ctx, verify_ctx};

fn setup_bin() -> (MatrixA, [Poly; M_COLS], Commitment) {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (b, y): ([Poly; M_COLS], Commitment) = sample_binary_for(&a, &[0x2B; 32]);
    assert!(check_relation_bin(&a, &b, &y));
    (a, b, y)
}

#[test]
fn bin_roundtrip() {
    let (a, b, y): (MatrixA, [Poly; M_COLS], Commitment) = setup_bin();
    let (p, _): (Proof, [u8; 32]) = prove_bin_ok(&a, &b, &y, 0xB1);
    assert_eq!(p.to_bytes().len(), PROOF_BYTES);
    verify_bin(&a, &y, &p).expect("bin verifies");
}

#[test]
fn bin_ctx_roundtrip_and_wrong_ctx() {
    let (a, b, y): (MatrixA, [Poly; M_COLS], Commitment) = setup_bin();
    let ctx: [u8; 32] = [0xC7; 32];
    let (p, _): (Proof, [u8; 32]) = prove_bin_ctx_ok(&a, &b, &y, 0xB1, &ctx);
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
    let (pb, _): (Proof, [u8; 32]) = prove_bin_ok(&a, &b, &yb, 0xB1);
    let (ps, _): (Proof, [u8; 32]) = prove_ok(&a, &w, &ys, t, 0x33);
    // `R_bin` proof under every `R*` verifier.
    assert!(verify(&a, &yb, 0, &pb).is_err());
    assert!(verify_ctx(&a, &yb, 0, &pb, &[9; 32]).is_err());
    // `R*` proof under every `R_bin` verifier.
    assert!(verify_bin(&a, &ys, &ps).is_err());
    assert!(verify_bin_ctx(&a, &ys, &ps, &[9; 32]).is_err());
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
        prove_bin(&a, &b, &y, &[7; 32]),
        Err(Error::UnsatisfiedRelation)
    );
}

#[test]
fn bin_oversize_ctx_fails_closed() {
    let (a, b, y): (MatrixA, [Poly; M_COLS], Commitment) = setup_bin();
    let big: Vec<u8> = vec![7; 2049];
    // Kind pinned like the R* path (mutation-found gap class).
    assert_eq!(
        sq_pq::prover::prove_bin_ctx(&a, &b, &y, &[7; 32], &big).map(|_| ()),
        Err(sq_pq::error::Error::TranscriptError)
    );
    let (p, _): (Proof, [u8; 32]) = prove_bin_ok(&a, &b, &y, 0xB1);
    assert_eq!(
        verify_bin_ctx(&a, &y, &p, &big).map(|_| ()),
        Err(sq_pq::error::Error::TranscriptError)
    );
}

/// Boundary: exactly 2048 B of context roundtrips on the bin path.
#[test]
fn bin_max_size_ctx_roundtrips() {
    let (a, b, y): (MatrixA, [Poly; M_COLS], Commitment) = setup_bin();
    let maxed: Vec<u8> = vec![9; 2048];
    let (p, _): (Proof, [u8; 32]) = prove_bin_ctx_ok(&a, &b, &y, 0xB2, &maxed);
    verify_bin_ctx(&a, &y, &p, &maxed).expect("2048 B ctx verifies");
}

#[test]
fn bin_nums_matrix_end_to_end() {
    let a: MatrixA = nums_matrix();
    let (b, y): ([Poly; M_COLS], Commitment) = sample_binary_for(&a, &[0x2B; 32]);
    let (p, _): (Proof, [u8; 32]) = prove_bin_ok(&a, &b, &y, 0xB1);
    verify_bin(&a, &y, &p).expect("NUMS bin path verifies");
}
