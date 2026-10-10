// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! Phase 1 tests: NUMS matrix (P1.5), hedged masks (P1.6), context binding (P1.7).

// `(a, w, y, t, p)` is standard lattice notation; renaming would hurt audit.
#![allow(clippy::many_single_char_names)]

use sq_pq::commit::{derive_matrix, nums_matrix};
use sq_pq::prover::{prove, prove_ctx, prove_ctx_hedged, prove_hedged, sample_witness_for};
use sq_pq::verifier::{verify, verify_ctx};

fn ctx_a() -> [u8; 96] {
    let mut c: [u8; 96] = [0x1f; 96];
    let tag: &[u8] = b"0l0-testnet-alpha/v1/tx0000000000000001";
    c[..tag.len()].copy_from_slice(tag);
    c
}

fn ctx_b() -> [u8; 96] {
    let mut c: [u8; 96] = ctx_a();
    c[95] ^= 1;
    c
}

#[test]
fn ctx_roundtrip_and_wrong_ctx_rejects() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let p = prove_ctx(&a, &w, &y, t, &[33; 32], &ctx_a()).expect("prove_ctx");
    assert_eq!(p.to_bytes().len(), sq_pq::params::PROOF_BYTES);
    verify_ctx(&a, &y, t, &p, &ctx_a()).expect("same ctx verifies");
    assert!(
        verify_ctx(&a, &y, t, &p, &ctx_b()).is_err(),
        "wrong ctx rejects"
    );
}

#[test]
fn legacy_and_ctx_paths_do_not_cross_verify() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let legacy = prove(&a, &w, &y, t, &[33; 32]).expect("prove");
    let ctxp = prove_ctx(&a, &w, &y, t, &[33; 32], &ctx_a()).expect("prove_ctx");
    assert!(
        verify(&a, &y, t, &ctxp).is_err(),
        "ctx proof fails legacy verify"
    );
    assert!(
        verify_ctx(&a, &y, t, &legacy, &ctx_a()).is_err(),
        "legacy proof fails ctx verify"
    );
    assert!(
        verify_ctx(&a, &y, t, &legacy, &[]).is_err(),
        "legacy proof fails ctx verify even with empty ctx"
    );
}

#[test]
fn oversize_ctx_fails_closed() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let big: Vec<u8> = vec![7; 2049];
    assert!(prove_ctx(&a, &w, &y, t, &[33; 32], &big).is_err());
    let p = prove(&a, &w, &y, t, &[33; 32]).expect("prove");
    assert!(verify_ctx(&a, &y, t, &p, &big).is_err());
}

#[test]
fn hedged_proofs_verify_under_legacy_verifier() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    // Hedging is prover-local (no wire change): legacy verifier accepts.
    let p = prove_hedged(&a, &w, &y, t, &[33; 32], &[44; 32]).expect("hedged");
    verify(&a, &y, t, &p).expect("legacy verify accepts hedged proof");
    let pc = prove_ctx_hedged(&a, &w, &y, t, &[33; 32], &ctx_a(), &[44; 32]).expect("ctx+hedge");
    verify_ctx(&a, &y, t, &pc, &ctx_a()).expect("ctx verify accepts hedged proof");
}

#[test]
fn hedge_determinism_and_entropy_sensitivity() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let p1 = prove_hedged(&a, &w, &y, t, &[33; 32], &[44; 32]).expect("h1");
    let p2 = prove_hedged(&a, &w, &y, t, &[33; 32], &[44; 32]).expect("h2");
    assert_eq!(p1.to_bytes(), p2.to_bytes(), "same entropy deterministic");
    let p3 = prove_hedged(&a, &w, &y, t, &[33; 32], &[45; 32]).expect("h3");
    assert_ne!(p1.to_bytes(), p3.to_bytes(), "fresh entropy changes masks");
    verify(&a, &y, t, &p3).expect("rotated-entropy proof verifies");
}

#[test]
fn salt_reuse_hazard_documented_and_hedge_fixes_cross_witness() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w1, y1, t1) = sample_witness_for(&a, &[22; 32]);
    let (w2, y2, t2) = sample_witness_for(&a, &[23; 32]);
    // Legacy: same salt + same witness = byte-identical proof (the hazard).
    let l1 = prove(&a, &w1, &y1, t1, &[33; 32]).expect("l1");
    let l2 = prove(&a, &w1, &y1, t1, &[33; 32]).expect("l2");
    assert_eq!(l1.to_bytes(), l2.to_bytes(), "salt reuse repeats masks");
    // Hedged: same salt, different witnesses = different masks.
    let h1 = prove_hedged(&a, &w1, &y1, t1, &[33; 32], &[0; 32]).expect("h1");
    let h2 = prove_hedged(&a, &w2, &y2, t2, &[33; 32], &[0; 32]).expect("h2");
    assert_ne!(h1.to_bytes(), h2.to_bytes(), "witness hedge diversifies");
}

#[test]
fn nums_matrix_end_to_end() {
    let a = nums_matrix();
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let p = prove_ctx_hedged(&a, &w, &y, t, &[33; 32], &ctx_a(), &[55; 32]).expect("prove");
    verify_ctx(&a, &y, t, &p, &ctx_a()).expect("NUMS deployment path verifies");
}
