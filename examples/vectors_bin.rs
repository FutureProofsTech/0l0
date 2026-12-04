// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Deterministic `R_bin` proof vector for the Python differential
//! (`tools/diff_bin.py`): prints `YB=` and `PROOFB=` hex lines for fixed
//! seeds. The Python model recomputes the same inputs and must match
//! byte-for-byte.
//!
//! Legacy-domain vectors (unhedged `prove_bin`): requires
//! `--features legacy`.

#[cfg(feature = "legacy")]
use sq_pq::commit::derive_matrix;
#[cfg(feature = "legacy")]
use sq_pq::prover::{prove_bin, sample_binary_for};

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
fn main() {
    let amat = derive_matrix(&[11; 32]).expect("matrix");
    let (b, y) = sample_binary_for(&amat, &[0x2B; 32]);
    let mut yflat: Vec<u8> = Vec::with_capacity(2304);
    for poly in &y {
        for c in poly {
            yflat.extend_from_slice(&c.to_le_bytes());
        }
    }
    println!("YB={}", hex(&yflat));
    // Working salt discovered under v3 acceptance (salt [9] exhausts here).
    let p = prove_bin(&amat, &b, &y, &[0; 32]).expect("prove_bin");
    println!("PROOFB={}", hex(&p.to_bytes()));
}

#[cfg(not(feature = "legacy"))]
fn main() {
    eprintln!("vectors_bin: requires `--features legacy` (byte-pinned differential)");
}
