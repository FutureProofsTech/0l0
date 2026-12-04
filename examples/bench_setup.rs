// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! One-time setup costs: matrix derivation and prepared contexts.

#![allow(clippy::many_single_char_names)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::missing_panics_doc)]
use sq_pq::commit::{derive_matrix, prepare_matrix};
use sq_pq::v9::mixed::{derive_mats_in, derive_mats_out, prepare_in, prepare_out};
use std::time::Instant;

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let q = |p: f64| v[((v.len() as f64 * p) as usize).min(v.len() - 1)];
    (v[0], q(0.5), q(0.99), v[v.len() - 1])
}

fn main() {
    let mut t: Vec<f64> = Vec::with_capacity(100);
    for i in 0..100u8 {
        let t0 = Instant::now();
        std::hint::black_box(derive_matrix(&[i; 32]).expect("v8 matrix"));
        t.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(t);
    println!("v8_matrix_derive: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    let a = derive_matrix(&[7; 32]).expect("v8 matrix");
    let mut t: Vec<f64> = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        std::hint::black_box(prepare_matrix(&a));
        t.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(t);
    println!("v8_prepare_matrix: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    let mut t: Vec<f64> = Vec::with_capacity(20);
    for i in 0..20u8 {
        let t0 = Instant::now();
        std::hint::black_box(derive_mats_in(&[i; 32]).expect("v9 mats"));
        t.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(t);
    println!("v9_derive_mats_in_5: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    let mi = derive_mats_in(&[7; 32]).expect("v9 mats");
    let mut t: Vec<f64> = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        std::hint::black_box(prepare_in(&mi));
        t.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(t);
    println!("v9_prepare_in: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
    let mo = derive_mats_out(&[7; 32]).expect("v9 mats");
    let mut t: Vec<f64> = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        std::hint::black_box(prepare_out(&mo));
        t.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(t);
    println!("v9_prepare_out: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
}
