// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! Deterministic proof vectors for the Python differential (`tools/diff_vectors.py`).
//!
//! Prints `Y=`, `T=`, and `SALT=`/`PROOF=` hex line pairs for fixed seeds.
//! The Python model recomputes the same inputs and must match byte-for-byte.
//! Phase 2.4d: two witness seeds × three salts each (all verified working
//! under v3 acceptance — vectors must NEVER exhaust).

use sq_pq::commit::derive_matrix;
use sq_pq::prover::{prove, sample_witness_for};

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s: String = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn emit_vector(amat: &sq_pq::commit::MatrixA, wseed: [u8; 32], salts: [[u8; 32]; 3]) {
    let (w, y, t) = sample_witness_for(amat, &wseed);
    let mut yflat: [u8; 2304] = [0; 2304];
    for (r, poly) in y.iter().enumerate() {
        for (k, c) in poly.iter().enumerate() {
            yflat[r * 256 + k * 4..r * 256 + k * 4 + 4].copy_from_slice(&c.to_le_bytes());
        }
    }
    println!("Y={}", hex(&yflat));
    println!("T={}", hex(&t.to_le_bytes()));
    for salt in salts {
        let p = prove(amat, &w, &y, t, &salt).expect("vector salt must work");
        println!("SALT={}", hex(&salt));
        println!("PROOF={}", hex(&p.to_bytes()));
    }
}

fn main() {
    let amat = derive_matrix(&[11; 32]).expect("matrix");
    // v3 working salts (acceptance ~0.25: [33]/[44] exhaust here).
    emit_vector(&amat, [22; 32], [[2; 32], [3; 32], [5; 32]]);
    emit_vector(&amat, [23; 32], [[0; 32], [2; 32], [3; 32]]);
}
