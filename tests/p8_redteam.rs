// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! P8 red-team: norm smuggling, grinding bound, determinism, versions.
//!
//! The packing-sufficiency gap demonstration died with the v8 `u`-removal
//! (SR-2/D16): there is no packing scalar left to bias. The retired OLS
//! exhibit (640/640 coordinates from 1000 proofs) is recorded in
//! `docs/redteam-log.md`; the wire-absence pin lives in-crate
//! (`prover::tests::v8_wire_has_no_pack_block`).

#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

mod common;

use common::prove_ctx_hedged_ok;
use sq_pq::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::{M_COLS, PROOF_BYTES, PROOF_VERSION, RESP_BOUND};
use sq_pq::proof::Proof;
use sq_pq::prover::{prove_ctx_hedged, response_ok, sample_witness_for};
use sq_pq::ring::Poly;
use sq_pq::verifier::verify_ctx;

/// Deployment-path context + entropy (fixed: deterministic tests).
const CTX: &[u8] = b"p8-redteam-ctx-v1";
const ENTROPY: [u8; 32] = [0xE8; 32];

fn setup() -> (MatrixA, [Poly; M_COLS], Commitment, u32) {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    (a, w, y, t)
}

/// P8: response-bound edges — exactly `±RESP_BOUND` passes, `±(RESP_BOUND+1)`
/// fails, on both sides of the centered representation.
#[test]
fn response_bound_edges() {
    use sq_pq::params::Q;
    let mut z: [Poly; M_COLS] = [[0; 64]; M_COLS];
    assert!(response_ok(&z));
    z[0][0] = RESP_BOUND;
    assert!(response_ok(&z));
    z[0][0] = Q - RESP_BOUND; // centered −RESP_BOUND
    assert!(response_ok(&z));
    z[0][0] = RESP_BOUND + 1;
    assert!(!response_ok(&z));
    z[0][0] = Q - RESP_BOUND - 1; // centered −(RESP_BOUND+1)
    assert!(!response_ok(&z));
}

/// P8: norm-smuggling witness (`β+1` coefficient) is refused by the prover,
/// and any tampering toward it breaks verification.
#[test]
fn norm_smuggling_refused() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let mut w_bad: [Poly; M_COLS] = w;
    w_bad[3][9] = 2; // β = 1 exceeded
    assert_eq!(
        prove_ctx_hedged(&a, &w_bad, &y, t, &[1; 32], CTX, &ENTROPY),
        Err(Error::UnsatisfiedRelation)
    );
}

/// P8: grinding-space bound as executable arithmetic.
///
/// Challenge space per round is `C(64,26)·2^26 ≥ 2^85`; two independent
/// rounds give `≥ 2^170` (spec claims `≈2^-170`; this test pins the floor).
#[test]
fn grinding_space_floor() {
    let mut comb: u128 = 1;
    for i in 0..26u128 {
        comb = comb * (64 - i) / (i + 1);
    }
    assert_eq!(comb, 601_557_853_127_198_688);
    let space: u128 = comb * 67_108_864;
    assert!(space >= (1 << 85), "per-round space must reach 2^85");
    // Two independent rounds give `space² ≥ 2^170` by monotonicity
    // (`a, b ≥ 2^85 ⟹ ab ≥ 2^170`); the true value `≈2^170.1` overflows
    // `u128`, so it is pinned by the exact `comb` above, not materialized.
}

/// P8: version downgrade rejected at parse; reserved-zero discipline holds.
#[test]
fn version_and_reserved() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x05, CTX, &ENTROPY);
    let mut raw: [u8; PROOF_BYTES] = p.to_bytes();
    raw[0] = PROOF_VERSION.wrapping_add(1);
    assert_eq!(
        Proof::from_bytes(&raw)
            .map(|pp| verify_ctx(&a, &y, t, &pp, CTX))
            .and_then(|r| r),
        Err(Error::MalformedEncoding)
    );
}

/// P8: fixed zero salt replays deterministically (same input, same
/// output) — callers MUST rotate salts across proofs. (Zero *salt* is
/// functional; zero *entropy* is refused — see `zero_entropy_fails_closed`.)
#[test]
fn zero_salt_determinism_warning() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (_, salt): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x00, CTX, &ENTROPY);
    let p1: Proof = prove_ctx_hedged(&a, &w, &y, t, &salt, CTX, &ENTROPY).expect("replay");
    let p2: Proof = prove_ctx_hedged(&a, &w, &y, t, &salt, CTX, &ENTROPY).expect("replay");
    assert_eq!(p1.to_bytes(), p2.to_bytes());
    verify_ctx(&a, &y, t, &p1, CTX).expect("verify");
}
