// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! v9 transfer bench: 1-in-2-out and 2-in-2-out prepared prove/verify.

#![allow(clippy::cast_precision_loss)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

use sq_pq::v9::commit::{add_noise, commit, Commitment};
use sq_pq::v9::mixed::{
    derive_mats_in, prepare_in, prepare_out, sample_in_for, sample_out_for, MatsOut, StmtIn,
    StmtOut, WitnessIn, WitnessOut,
};
use sq_pq::v9::ring::{add_mod, Poly, NCOEFFS};
use sq_pq::v9::transfer::{prove_transfer, verify_transfer, TransferStmt, TransferWitness};
use std::time::Instant;

const CTX: &[u8] = b"v9-transfer-bench-ctx";
const ENTROPY: [u8; 32] = [0xB7; 32];

fn bits_of(amount: u32) -> Poly {
    let mut b: Poly = [0; NCOEFFS];
    for (k, c) in b.iter_mut().take(20).enumerate() {
        *c = (amount >> k) & 1;
    }
    b
}

const fn amount_elem(amount: u32) -> Poly {
    let mut a: Poly = [0; NCOEFFS];
    a[0] = amount;
    a
}

fn add_comm(mut a: Commitment, b: &Commitment) -> Commitment {
    for (dst, src) in a.iter_mut().zip(b.iter()) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d = add_mod(*d, *s);
        }
    }
    a
}

fn make_input(mi: &sq_pq::v9::mixed::MatsIn, seed: &[u8; 32], amount: u32) -> (WitnessIn, StmtIn) {
    let (mut w, s) = sample_in_for(mi, seed);
    w.b = bits_of(amount);
    w.a = amount_elem(amount);
    let cv = add_noise(
        &{
            let mut c = commit(&mi.av, &w.rv);
            for p in &mut c {
                p[0] = add_mod(p[0], w.a[0]);
            }
            c
        },
        &w.ev,
    );
    let cm0 = add_noise(
        &{
            let mut c = commit(&mi.am, &w.rm);
            for p in &mut c {
                p[0] = add_mod(p[0], w.a[0]);
            }
            c
        },
        &w.em,
    );
    let link = commit(&mi.apk, &s.pk);
    let cm = add_comm(cm0, &link);
    (
        w,
        StmtIn {
            cv,
            cm,
            pk: s.pk,
            n: s.n,
        },
    )
}

fn make_output(
    mo: &MatsOut,
    recipient: &Commitment,
    seed: &[u8; 32],
    amount: u32,
) -> (WitnessOut, StmtOut) {
    let (mut w, _) = sample_out_for(mo, recipient, seed);
    w.b = bits_of(amount);
    w.a = amount_elem(amount);
    let cv = add_noise(
        &{
            let mut c = commit(&mo.av, &w.rv);
            for p in &mut c {
                p[0] = add_mod(p[0], w.a[0]);
            }
            c
        },
        &w.ev,
    );
    let cm0 = add_noise(
        &{
            let mut c = commit(&mo.am, &w.rm);
            for p in &mut c {
                p[0] = add_mod(p[0], w.a[0]);
            }
            c
        },
        &w.em,
    );
    let link = commit(&mo.apk, recipient);
    let cm = add_comm(cm0, &link);
    (
        w,
        StmtOut {
            cv,
            cm,
            recipient: *recipient,
        },
    )
}

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let q = |p: f64| v[((v.len() as f64 * p) as usize).min(v.len() - 1)];
    (v[0], q(0.5), q(0.99), v[v.len() - 1])
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::large_stack_frames)]
fn main() {
    let mi = derive_mats_in(&[11; 32]).expect("mats");
    let mo = MatsOut {
        av: mi.av.clone(),
        am: mi.am.clone(),
        apk: mi.apk.clone(),
    };
    let pin = prepare_in(&mi);
    let pout = prepare_out(&mo);
    let (wi0, si0) = make_input(&mi, &[41; 32], 600);
    let (wi1, si1) = make_input(&mi, &[42; 32], 400);
    let recipient = si0.pk;
    let (wo0, so0) = make_output(&mo, &recipient, &[43; 32], 500);
    let (wo1, so1) = make_output(&mo, &recipient, &[44; 32], 493);
    let stmt = TransferStmt {
        inputs: vec![si0, si1],
        outputs: vec![so0, so1],
        fee: 7,
    };
    let wit = TransferWitness {
        inputs: vec![wi0, wi1],
        outputs: vec![wo0, wo1],
    };
    let mut salts: Vec<[u8; 32]> = Vec::new();
    for i in 0..2000u32 {
        let mut salt: [u8; 32] = [0x61; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if prove_transfer(&pin, &pout, &stmt, &wit, &salt, CTX, &ENTROPY).is_ok() {
            salts.push(salt);
            if salts.len() == 51 {
                break;
            }
        }
    }
    assert_eq!(salts.len(), 51, "sampler suspect");
    let p0 = prove_transfer(&pin, &pout, &stmt, &wit, &salts[0], CTX, &ENTROPY).expect("proof");
    verify_transfer(&pin, &pout, &stmt, &p0, CTX).expect("verify");
    println!("transfer_2x2_bytes = {}", p0.to_bytes().len());
    let mut tp: Vec<f64> = Vec::with_capacity(50);
    for salt in salts.iter().skip(1) {
        let t0 = Instant::now();
        std::hint::black_box(
            prove_transfer(&pin, &pout, &stmt, &wit, salt, CTX, &ENTROPY).expect("prove"),
        );
        tp.push(t0.elapsed().as_nanos() as f64);
    }
    let mut tv: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        verify_transfer(&pin, &pout, &stmt, &p0, CTX).expect("verify");
        std::hint::black_box(&p0);
        tv.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tp);
    println!("transfer prove  : min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=50)");
    let (a, b, c, d) = stats(tv);
    println!("transfer verify : min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=200)");

    // ---- 1-in-2-out ----
    let (wi, si) = make_input(&mi, &[51; 32], 1000);
    let recipient = si.pk;
    let (wo0, so0) = make_output(&mo, &recipient, &[52; 32], 500);
    let (wo1, so1) = make_output(&mo, &recipient, &[53; 32], 493);
    let stmt1 = TransferStmt {
        inputs: vec![si],
        outputs: vec![so0, so1],
        fee: 7,
    };
    let wit_1x2 = TransferWitness {
        inputs: vec![wi],
        outputs: vec![wo0, wo1],
    };
    let mut salts1: Vec<[u8; 32]> = Vec::new();
    for i in 0..2000u32 {
        let mut salt: [u8; 32] = [0x62; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if prove_transfer(&pin, &pout, &stmt1, &wit_1x2, &salt, CTX, &ENTROPY).is_ok() {
            salts1.push(salt);
            if salts1.len() == 21 {
                break;
            }
        }
    }
    assert_eq!(salts1.len(), 21, "sampler suspect 1x2");
    let p1 = prove_transfer(&pin, &pout, &stmt1, &wit_1x2, &salts1[0], CTX, &ENTROPY)
        .expect("proof 1x2");
    verify_transfer(&pin, &pout, &stmt1, &p1, CTX).expect("verify 1x2");
    println!("transfer_1x2_bytes = {}", p1.to_bytes().len());
    let mut tp1: Vec<f64> = Vec::with_capacity(20);
    for salt in salts1.iter().skip(1) {
        let t0 = Instant::now();
        std::hint::black_box(
            prove_transfer(&pin, &pout, &stmt1, &wit_1x2, salt, CTX, &ENTROPY).expect("prove 1x2"),
        );
        tp1.push(t0.elapsed().as_nanos() as f64);
    }
    let mut tv1: Vec<f64> = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        verify_transfer(&pin, &pout, &stmt1, &p1, CTX).expect("verify 1x2");
        std::hint::black_box(&p1);
        tv1.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tp1);
    println!("transfer1x2 prove  : min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=20)");
    let (a, b, c, d) = stats(tv1);
    println!("transfer1x2 verify : min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=100)");

    // ---- max 8-in-8-out ----
    let mut ins_wit: Vec<WitnessIn> = Vec::with_capacity(8);
    let mut ins_stmt: Vec<StmtIn> = Vec::with_capacity(8);
    for i in 0..8u8 {
        let mut seed: [u8; 32] = [0x70; 32];
        seed[0] = i;
        let (w, st) = make_input(&mi, &seed, 125);
        ins_wit.push(w);
        ins_stmt.push(st);
    }
    let recipient8 = ins_stmt[0].pk;
    let mut outs_wit: Vec<WitnessOut> = Vec::with_capacity(8);
    let mut outs_stmt: Vec<StmtOut> = Vec::with_capacity(8);
    for i in 0..8u8 {
        let mut seed: [u8; 32] = [0x80; 32];
        seed[0] = i;
        let (w, st) = make_output(&mo, &recipient8, &seed, 124);
        outs_wit.push(w);
        outs_stmt.push(st);
    }
    let stmt8 = TransferStmt {
        inputs: ins_stmt,
        outputs: outs_stmt,
        fee: 8,
    };
    let wit8 = TransferWitness {
        inputs: ins_wit,
        outputs: outs_wit,
    };
    let mut p8 = None;
    for i in 0..40u32 {
        let mut salt: [u8; 32] = [0x63; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove_transfer(&pin, &pout, &stmt8, &wit8, &salt, CTX, &ENTROPY) {
            p8 = Some(p);
            break;
        }
    }
    let p8 = p8.expect("proof 8x8");
    assert_eq!(p8.to_bytes().len(), sq_pq::v9::transfer::MAX_PROOF_BYTES);
    verify_transfer(&pin, &pout, &stmt8, &p8, CTX).expect("verify 8x8");
    println!("transfer_8x8_bytes = {}", p8.to_bytes().len());
    let t0 = Instant::now();
    std::hint::black_box(
        prove_transfer(&pin, &pout, &stmt8, &wit8, &[0x64; 32], CTX, &ENTROPY)
            .or_else(|_| prove_transfer(&pin, &pout, &stmt8, &wit8, &[0x65; 32], CTX, &ENTROPY))
            .expect("8x8 reprove"),
    );
    let t8p = t0.elapsed().as_nanos() as f64;
    let t0 = Instant::now();
    verify_transfer(&pin, &pout, &stmt8, &p8, CTX).expect("8x8 verify");
    let t8v = t0.elapsed().as_nanos() as f64;
    println!("transfer8x8 prove  : {t8p:.0} ns");
    println!("transfer8x8 verify : {t8v:.0} ns");
}
