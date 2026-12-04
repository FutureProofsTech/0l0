// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! End-to-end prove/verify (P6 gate) + red-team spot checks.

#![allow(clippy::missing_panics_doc)]
// `(a, w, y, t, p)` is standard lattice notation; renaming would hurt audit.
#![allow(clippy::many_single_char_names)]

mod common;

use common::prove_ctx_hedged_ok;
use sq_pq::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::{M_COLS, PROOF_BYTES, T1_DIGEST_BYTES};
use sq_pq::proof::Proof;
use sq_pq::prover::{prove_ctx_hedged, sample_witness_for};
use sq_pq::ring::Poly;
use sq_pq::verifier::verify_ctx;

/// Deployment-path context + entropy (fixed: deterministic tests; the
/// reject-zero rule, not freshness, is what these tests exercise).
const CTX: &[u8] = b"prove-verify-ctx-v1";
const ENTROPY: [u8; 32] = [0xE1; 32];

fn setup() -> (MatrixA, [Poly; M_COLS], Commitment, u32) {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    (a, w, y, t)
}

#[test]
fn roundtrip_accepts() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    const { assert!(PROOF_BYTES <= 10_240) };
    assert_eq!(p.to_bytes().len(), PROOF_BYTES);
    verify_ctx(&a, &y, t, &p, CTX).expect("verify");
}

#[test]
fn roundtrip_second_salt() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x44, CTX, &ENTROPY);
    verify_ctx(&a, &y, t, &p, CTX).expect("verify");
}

#[test]
fn prover_refuses_unsatisfied() {
    let (a, w, mut y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    y[0][0] = y[0][0].wrapping_add(1) % 1_073_750_017;
    assert_eq!(
        prove_ctx_hedged(&a, &w, &y, t, &[33; 32], CTX, &ENTROPY),
        Err(Error::UnsatisfiedRelation)
    );
}

#[test]
fn wrong_y_rejects() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    let mut y2: Commitment = y;
    y2[1][7] = y2[1][7].wrapping_add(1) % 1_073_750_017;
    assert!(verify_ctx(&a, &y2, t, &p, CTX).is_err());
}

#[test]
fn wrong_t_rejects() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    assert!(verify_ctx(&a, &y, t.wrapping_add(1) % 1_073_750_017, &p, CTX).is_err());
}

#[test]
fn tampered_response_rejects() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (mut p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    // Flip a byte inside round-0 `z` (offset 1 + T1_DIGEST_BYTES + 100).
    p.body[1 + T1_DIGEST_BYTES + 100] ^= 1;
    assert!(verify_ctx(&a, &y, t, &p, CTX).is_err());
}

#[test]
fn tampered_commitment_rejects() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (mut p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    p.body[10] ^= 0xFF;
    assert!(verify_ctx(&a, &y, t, &p, CTX).is_err());
}

#[test]
fn bitflip_sweep_rejects() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    // Exhaustive: every byte × all 8 bits (v8 proofs are 1265 B — the full
    // 10,120-mutant sweep runs in seconds; no sampling needed).
    let mut checked: usize = 0;
    for i in 0..PROOF_BYTES {
        for b in 0..8u32 {
            let mut tmp: [u8; PROOF_BYTES] = raw;
            tmp[i] ^= 1 << b;
            // Position 0 is the version byte: any flip must fail at parse.
            let res: Result<(), Error> = Proof::from_bytes(&tmp)
                .map(|pp| verify_ctx(&a, &y, t, &pp, CTX))
                .and_then(|r| r);
            assert!(res.is_err(), "bitflip at {i}:{b} must reject");
            checked += 1;
        }
    }
    assert_eq!(checked, PROOF_BYTES * 8);
}
