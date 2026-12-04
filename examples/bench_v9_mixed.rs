// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 mixed bench: prepared prove/verify for input/output notes.

#![allow(clippy::cast_precision_loss)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::missing_panics_doc)]

use sq_pq::v9::mixed::{
    derive_mats_in, derive_mats_out, prepare_in, prepare_out, prove_in_prepared,
    prove_out_prepared, sample_in_for, sample_out_for, verify_in_prepared, verify_out_prepared,
    M_IN_BYTES, M_OUT_BYTES,
};
use std::time::Instant;

const CTX: &[u8] = b"v9-mixed-bench-ctx";
const ENTROPY: [u8; 32] = [0xB6; 32];

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let q = |p: f64| v[((v.len() as f64 * p) as usize).min(v.len() - 1)];
    (v[0], q(0.5), q(0.99), v[v.len() - 1])
}

fn main() {
    let mi = derive_mats_in(&[11; 32]).expect("mats");
    let mo = derive_mats_out(&[11; 32]).expect("mats");
    let pi = prepare_in(&mi);
    let po = prepare_out(&mo);
    let (wi, si) = sample_in_for(&mi, &[22; 32]);
    let (wo, so) = sample_out_for(&mo, &si.pk, &[23; 32]);

    let mut salts_in: Vec<[u8; 32]> = Vec::new();
    for i in 0..2000u32 {
        let mut salt: [u8; 32] = [0x41; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if prove_in_prepared(&pi, &wi, &si, &salt, CTX, &ENTROPY).is_ok() {
            salts_in.push(salt);
            if salts_in.len() == 51 {
                break;
            }
        }
    }
    let mut salts_out: Vec<[u8; 32]> = Vec::new();
    for i in 0..2000u32 {
        let mut salt: [u8; 32] = [0x42; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if prove_out_prepared(&po, &wo, &so, &salt, CTX, &ENTROPY).is_ok() {
            salts_out.push(salt);
            if salts_out.len() == 51 {
                break;
            }
        }
    }
    assert_eq!(salts_in.len(), 51, "input sampler suspect");
    assert_eq!(salts_out.len(), 51, "output sampler suspect");
    let pin = prove_in_prepared(&pi, &wi, &si, &salts_in[0], CTX, &ENTROPY).expect("in");
    let pout = prove_out_prepared(&po, &wo, &so, &salts_out[0], CTX, &ENTROPY).expect("out");
    verify_in_prepared(&pi, &si, &pin, CTX).expect("in verify");
    verify_out_prepared(&po, &so, &pout, CTX).expect("out verify");

    println!("mixed_in_bytes  = {M_IN_BYTES}");
    println!("mixed_out_bytes = {M_OUT_BYTES}");

    let mut tpi: Vec<f64> = Vec::with_capacity(50);
    for salt in salts_in.iter().skip(1) {
        let t0 = Instant::now();
        std::hint::black_box(
            prove_in_prepared(&pi, &wi, &si, salt, CTX, &ENTROPY).expect("prove in"),
        );
        tpi.push(t0.elapsed().as_nanos() as f64);
    }
    let mut tpo: Vec<f64> = Vec::with_capacity(50);
    for salt in salts_out.iter().skip(1) {
        let t0 = Instant::now();
        std::hint::black_box(
            prove_out_prepared(&po, &wo, &so, salt, CTX, &ENTROPY).expect("prove out"),
        );
        tpo.push(t0.elapsed().as_nanos() as f64);
    }
    let mut tvi: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        verify_in_prepared(&pi, &si, &pin, CTX).expect("verify in");
        std::hint::black_box(&pin);
        tvi.push(t0.elapsed().as_nanos() as f64);
    }
    let mut tvo: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        verify_out_prepared(&po, &so, &pout, CTX).expect("verify out");
        std::hint::black_box(&pout);
        tvo.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tpi);
    println!("prove_in  : min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=50)");
    let (a, b, c, d) = stats(tpo);
    println!("prove_out : min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=50)");
    let (a, b, c, d) = stats(tvi);
    println!("verify_in : min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=200)");
    let (a, b, c, d) = stats(tvo);
    println!("verify_out: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=200)");
}
