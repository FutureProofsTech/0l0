// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v8 mixed prepared/unprepared prove + verify bench.

#![allow(clippy::similar_names)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::too_many_lines)]
use sq_chain::real::{mixed_mats_in, mixed_mats_out};
use sq_pq::mixed::{
    prepare_mixed_in, prepare_mixed_out, prove_mixed_in_hedged, prove_mixed_in_hedged_prepared,
    prove_mixed_out_hedged_prepared, sample_mixed_in_for, sample_mixed_out_for, verify_mixed_in,
    verify_mixed_in_prepared, verify_mixed_out_prepared,
};
use std::time::Instant;

const CTX: &[u8] = b"v8-mixed-bench";
const ENTROPY: [u8; 32] = [0xB8; 32];

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let q = |p: f64| v[((v.len() as f64 * p) as usize).min(v.len() - 1)];
    (v[0], q(0.5), q(0.99), v[v.len() - 1])
}

fn main() {
    let mi = mixed_mats_in(b"chain-A").expect("mats");
    let mo = mixed_mats_out();
    let pin = prepare_mixed_in(&mi);
    let pout = prepare_mixed_out(&mo);
    let (wi, si) = sample_mixed_in_for(&mi, &[22; 32]);
    let (wo, so) = sample_mixed_out_for(&mo, &si.pk, &[23; 32]);
    let mut si_salts: Vec<[u8; 32]> = Vec::new();
    for i in 0..2000u32 {
        let mut salt: [u8; 32] = [0x41; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if prove_mixed_in_hedged_prepared(&pin, &wi, &si, &salt, CTX, &ENTROPY).is_ok() {
            si_salts.push(salt);
            if si_salts.len() == 21 {
                break;
            }
        }
    }
    let mut so_salts: Vec<[u8; 32]> = Vec::new();
    for i in 0..2000u32 {
        let mut salt: [u8; 32] = [0x42; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if prove_mixed_out_hedged_prepared(&pout, &wo, &so, &salt, CTX, &ENTROPY).is_ok() {
            so_salts.push(salt);
            if so_salts.len() == 21 {
                break;
            }
        }
    }
    assert_eq!(si_salts.len(), 21, "in sampler");
    assert_eq!(so_salts.len(), 21, "out sampler");
    let pi =
        prove_mixed_in_hedged_prepared(&pin, &wi, &si, &si_salts[0], CTX, &ENTROPY).expect("in");
    let po =
        prove_mixed_out_hedged_prepared(&pout, &wo, &so, &so_salts[0], CTX, &ENTROPY).expect("out");
    verify_mixed_in_prepared(&pin, &si, &pi, Some(CTX)).expect("in verify");
    verify_mixed_out_prepared(&pout, &so, &po, Some(CTX)).expect("out verify");
    println!(
        "v8_mixed in={} out={}",
        pi.to_bytes().len(),
        po.to_bytes().len()
    );

    let mut tp: Vec<f64> = Vec::with_capacity(20);
    for salt in si_salts.iter().skip(1) {
        let t0 = Instant::now();
        std::hint::black_box(
            prove_mixed_in_hedged_prepared(&pin, &wi, &si, salt, CTX, &ENTROPY).expect("prove in"),
        );
        tp.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tp);
    println!("v8_mixed_in_prove_prepared: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    let mut tp: Vec<f64> = Vec::with_capacity(20);
    for salt in so_salts.iter().skip(1) {
        let t0 = Instant::now();
        std::hint::black_box(
            prove_mixed_out_hedged_prepared(&pout, &wo, &so, salt, CTX, &ENTROPY)
                .expect("prove out"),
        );
        tp.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tp);
    println!("v8_mixed_out_prove_prepared: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    let mut tv: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        verify_mixed_in_prepared(&pin, &si, &pi, Some(CTX)).expect("verify in");
        tv.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tv);
    println!("v8_mixed_in_verify_prepared: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    let mut tv: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        verify_mixed_out_prepared(&pout, &so, &po, Some(CTX)).expect("verify out");
        tv.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tv);
    println!("v8_mixed_out_verify_prepared: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");

    // Unprepared input (matrix hashing per call) spot check.
    let mut tn: Vec<f64> = Vec::with_capacity(10);
    for salt in si_salts.iter().skip(1).take(10) {
        let t0 = Instant::now();
        if prove_mixed_in_hedged(&mi, &wi, &si, salt, CTX, &ENTROPY).is_ok() {
            tn.push(t0.elapsed().as_nanos() as f64);
        }
    }
    if !tn.is_empty() {
        let (a, b, c, d) = stats(tn);
        println!("v8_mixed_in_prove_unprepared: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    }
    let mut tv: Vec<f64> = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        verify_mixed_in(&mi, &si, &pi, Some(CTX)).expect("verify in raw");
        tv.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tv);
    println!("v8_mixed_in_verify_unprepared: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    println!(
        "size_of PreparedMixedIn={} PreparedMixedOut={}",
        core::mem::size_of::<sq_pq::mixed::PreparedMixedIn>(),
        core::mem::size_of::<sq_pq::mixed::PreparedMixedOut>()
    );
}
