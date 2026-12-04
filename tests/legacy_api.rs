// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Legacy-domain API coverage (WS3.1/D18): the `legacy`-gated provers and
//! verifiers keep working for the Python differential and byte-pinned
//! vectors. This file compiles and runs ONLY with `--features legacy`.
//! Production paths MUST NOT use this API (enforced by the CI API gate;
//! see `.github/workflows/ci.yml`).

#![cfg(feature = "legacy")]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

mod common;

use common::{full_salt, prove_bin_ok, prove_mixed_in_ok, prove_mixed_out_ok, prove_ok};
use sq_pq::commit::{derive_matrix, Commitment};
use sq_pq::mixed::{
    sample_mixed_in_for, sample_mixed_out_for, verify_mixed_in, verify_mixed_out, ChainMat34,
    MixedMatsIn, MixedMatsOut,
};
use sq_pq::params::M_COLS;
use sq_pq::prover::{prove, sample_binary_for, sample_witness_for};
use sq_pq::ring::{Poly, NCOEFFS};
use sq_pq::verifier::{verify, verify_bin};

fn submat34(seed: &[u8; 32]) -> ChainMat34 {
    let full = derive_matrix(seed).expect("matrix");
    let mut out: ChainMat34 = [[[0; NCOEFFS]; 4]; 3];
    for (r, row) in out.iter_mut().enumerate() {
        for (c, poly) in row.iter_mut().enumerate() {
            *poly = full[r][c];
        }
    }
    out
}

#[test]
fn legacy_star_roundtrip() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    let (p, _) = prove_ok(&a, &w, &y, t, 0x33);
    verify(&a, &y, t, &p).expect("legacy verifies");
}

#[test]
fn legacy_bin_roundtrip() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (b, y): ([Poly; M_COLS], Commitment) = sample_binary_for(&a, &[0x2B; 32]);
    let (p, _) = prove_bin_ok(&a, &b, &y, 0xB1);
    verify_bin(&a, &y, &p).expect("legacy bin verifies");
}

#[test]
fn legacy_mixed_roundtrip() {
    let a: MixedMatsIn = MixedMatsIn {
        a_v: derive_matrix(&[11; 32]).expect("matrix"),
        a_m: derive_matrix(&[12; 32]).expect("matrix"),
        a_pk: derive_matrix(&[13; 32]).expect("matrix"),
        a_p: submat34(&[14; 32]),
        a_n: submat34(&[15; 32]),
    };
    let (w, s) = sample_mixed_in_for(&a, &[0xD1; 32]);
    let (p, _) = prove_mixed_in_ok(&a, &w, &s, 0xE1, None);
    verify_mixed_in(&a, &s, &p, None).expect("legacy mixed-in verifies");
    let ao: MixedMatsOut = MixedMatsOut {
        a_v: a.a_v,
        a_m: a.a_m,
        a_pk: a.a_pk,
    };
    let (wo, so) = sample_mixed_out_for(&ao, &s.pk, &[0xD2; 32]);
    let (po, _) = prove_mixed_out_ok(&ao, &wo, &so, 0xE2, None);
    verify_mixed_out(&ao, &so, &po, None).expect("legacy mixed-out verifies");
}

/// Documents WHY legacy is gated: the salt path is fully deterministic
/// (SR-1 hazard signature — the full witness-recovery exhibit lives
/// in-crate as `sr1_public_salt_recovers_witness_unhedged_only`).
#[test]
fn legacy_salt_path_deterministic() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    // First working salt replays byte-identically (public-salt masks).
    let mut done: bool = false;
    for i in 0..50u32 {
        let s: [u8; 32] = full_salt(0x33, i);
        if prove(&a, &w, &y, t, &s).is_ok() {
            let l1 = prove(&a, &w, &y, t, &s).expect("replay");
            let l2 = prove(&a, &w, &y, t, &s).expect("replay");
            assert_eq!(l1.to_bytes(), l2.to_bytes());
            done = true;
            break;
        }
    }
    assert!(done, "legacy determinism exhibit needs a working salt");
}
