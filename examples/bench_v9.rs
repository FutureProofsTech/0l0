// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 MLWE engine bench: prove/verify distributions and wire size.

#![allow(clippy::many_single_char_names)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::missing_panics_doc)]

use sq_pq::params_v9::PROOF_BYTES_V9;
use sq_pq::v9::commit::derive_matrix;
use sq_pq::v9::prover::{prove, sample_witness_for};
use sq_pq::v9::verifier::verify;
use std::time::Instant;

const CTX: &[u8] = b"v9-bench-ctx";
const ENTROPY: [u8; 32] = [0xBB; 32];

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let q = |p: f64| v[((v.len() as f64 * p) as usize).min(v.len() - 1)];
    (v[0], q(0.5), q(0.99), v[v.len() - 1])
}

fn main() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, e, y, t) = sample_witness_for(&a, &[22; 32]);
    let mut salts: Vec<[u8; 32]> = Vec::new();
    for i in 0..1000u32 {
        let mut salt: [u8; 32] = [0x51; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if prove(&a, &w, &e, &y, t, &salt, CTX, &ENTROPY).is_ok() {
            salts.push(salt);
            if salts.len() == 201 {
                break;
            }
        }
    }
    assert_eq!(salts.len(), 201, "sampler suspect");
    let p0 = prove(&a, &w, &e, &y, t, &salts[0], CTX, &ENTROPY).expect("prove");
    verify(&a, &y, t, &p0, CTX).expect("verify");
    println!("proof_bytes_v9 = {PROOF_BYTES_V9}");
    let mut tp: Vec<f64> = Vec::with_capacity(200);
    for salt in salts.iter().skip(1) {
        let t0 = Instant::now();
        std::hint::black_box(prove(&a, &w, &e, &y, t, salt, CTX, &ENTROPY).expect("prove"));
        tp.push(t0.elapsed().as_nanos() as f64);
    }
    let mut tv: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        assert!(verify(&a, &y, t, &p0, CTX).is_ok());
        std::hint::black_box(&p0);
        tv.push(t0.elapsed().as_nanos() as f64);
    }
    let (pn, p5, p9, px) = stats(tp);
    let (vn, v5, v9, vx) = stats(tv);
    println!("v9 prove   : min={pn:.0} p50={p5:.0} p99={p9:.0} max={px:.0} ns (n=200)");
    println!("v9 verifier: min={vn:.0} p50={v5:.0} p99={v9:.0} max={vx:.0} ns (n=200)");
}
