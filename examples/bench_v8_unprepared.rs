// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v8 R* unprepared-path bench (matrix hashing/transforms per call).

#![allow(clippy::many_single_char_names)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::missing_panics_doc)]
use sq_pq::commit::derive_matrix;
use sq_pq::prover::{prove_ctx_hedged, sample_witness_for};
use sq_pq::verifier::verify_ctx;
use std::time::Instant;

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let q = |p: f64| v[((v.len() as f64 * p) as usize).min(v.len() - 1)];
    (v[0], q(0.5), q(0.99), v[v.len() - 1])
}

fn main() {
    const CTX: &[u8] = b"v8-unprepared-bench";
    const ENTROPY: [u8; 32] = [0xB9; 32];
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let mut salts: Vec<[u8; 32]> = Vec::new();
    for i in 0..2000u32 {
        let mut salt: [u8; 32] = [0x51; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if prove_ctx_hedged(&a, &w, &y, t, &salt, CTX, &ENTROPY).is_ok() {
            salts.push(salt);
            if salts.len() == 21 {
                break;
            }
        }
    }
    assert_eq!(salts.len(), 21, "sampler");
    let p = prove_ctx_hedged(&a, &w, &y, t, &salts[0], CTX, &ENTROPY).expect("proof");
    verify_ctx(&a, &y, t, &p, CTX).expect("verify");
    let mut tp: Vec<f64> = Vec::with_capacity(20);
    for s in salts.iter().skip(1) {
        let t0 = Instant::now();
        std::hint::black_box(prove_ctx_hedged(&a, &w, &y, t, s, CTX, &ENTROPY).expect("prove"));
        tp.push(t0.elapsed().as_nanos() as f64);
    }
    let mut tv: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        verify_ctx(&a, &y, t, &p, CTX).expect("verify");
        tv.push(t0.elapsed().as_nanos() as f64);
    }
    let (a0, b, c, d) = stats(tp);
    println!("v8_unprepared_prove: min={a0:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    let (a0, b, c, d) = stats(tv);
    println!("v8_unprepared_verify: min={a0:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
}
