// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Deterministic `R_mixed` proof vectors (`tools/diff_mixed.py`): prints
//! `MY*`/`PROOFM*` hex lines. The Python model recomputes byte-for-byte.
//!
//! Legacy-domain vectors (unhedged mixed provers): requires
//! `--features legacy`.

#[cfg(feature = "legacy")]
use sq_pq::commit::derive_matrix;
#[cfg(feature = "legacy")]
use sq_pq::mixed::{
    prove_mixed_in, prove_mixed_out, sample_mixed_in_for, sample_mixed_out_for, ChainMat34,
    MixedMatsIn, MixedMatsOut,
};
#[cfg(feature = "legacy")]
use sq_pq::ring::NCOEFFS;

#[cfg(feature = "legacy")]
fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s: String = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(feature = "legacy")]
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

#[cfg(feature = "legacy")]
fn flat9(c: &sq_pq::commit::Commitment) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(2304);
    for poly in c {
        for x in poly {
            v.extend_from_slice(&x.to_le_bytes());
        }
    }
    v
}

#[cfg(feature = "legacy")]
fn flat3(c: &sq_pq::mixed::ChainCom3) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(768);
    for poly in c {
        for x in poly {
            v.extend_from_slice(&x.to_le_bytes());
        }
    }
    v
}

#[cfg(feature = "legacy")]
fn main() {
    let mats: MixedMatsIn = MixedMatsIn {
        a_v: derive_matrix(&[11; 32]).expect("matrix"),
        a_m: derive_matrix(&[12; 32]).expect("matrix"),
        a_pk: derive_matrix(&[13; 32]).expect("matrix"),
        a_p: submat34(&[14; 32]),
        a_n: submat34(&[15; 32]),
    };
    let (wit, stmt) = sample_mixed_in_for(&mats, &[0xD1; 32]);
    println!("MYCV={}", hex(&flat9(&stmt.cv)));
    println!("MYCM={}", hex(&flat9(&stmt.cm)));
    println!("MYPK={}", hex(&flat3(&stmt.pk)));
    println!("MYN={}", hex(&flat3(&stmt.n)));
    // Working salts discovered under mixed acceptance (see diff_mixed.py).
    let proof_in = prove_mixed_in(&mats, &wit, &stmt, &[0; 32], None).expect("prove in");
    println!("PROOFMI={}", hex(&proof_in.to_bytes()));
    let mats_out: MixedMatsOut = MixedMatsOut {
        a_v: mats.a_v,
        a_m: mats.a_m,
        a_pk: mats.a_pk,
    };
    let (wit_out, stmt_out) = sample_mixed_out_for(&mats_out, &stmt.pk, &[0xD2; 32]);
    println!("MOCV={}", hex(&flat9(&stmt_out.cv)));
    println!("MOCM={}", hex(&flat9(&stmt_out.cm)));
    // Working salt discovered under mixed acceptance.
    let proof_out =
        prove_mixed_out(&mats_out, &wit_out, &stmt_out, &[0; 32], None).expect("prove out");
    println!("PROOFMO={}", hex(&proof_out.to_bytes()));
}

#[cfg(not(feature = "legacy"))]
fn main() {
    eprintln!("vectors_mixed: requires `--features legacy` (byte-pinned differential)");
}
