// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! v9 chain bench: note build, tx prove, consensus validation.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::large_stack_frames)]
use sq_chain::merkle::MerkleTree;
use sq_chain::v9::{build_note, build_output, cm_leaf, V9Tx, V9TxInput};
use std::collections::HashSet;
use std::time::Instant;

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let q = |p: f64| v[((v.len() as f64 * p) as usize).min(v.len() - 1)];
    (v[0], q(0.5), q(0.99), v[v.len() - 1])
}

fn main() {
    std::thread::Builder::new()
        .stack_size(32 * 1024 * 1024)
        .spawn(run)
        .expect("thread")
        .join()
        .expect("join");
}

fn run() {
    let in0 = build_note(1000, &[11; 32], &[12; 32], b"chain-A").expect("in0");
    let recipient = in0.pk.0;
    let out0 = build_output(500, &recipient, &[13; 32]).expect("out0");
    let out1 = build_output(493, &recipient, &[14; 32]).expect("out1");
    let mut tree = MerkleTree::new();
    let idx = tree.insert(cm_leaf(&in0.cm)).expect("leaf");
    let root = tree.root();
    let inputs = vec![V9TxInput {
        note: in0,
        path: tree.path(idx).expect("path"),
    }];
    let outputs = vec![out0, out1];
    let entropy: [u8; 32] = [0xE4; 32];
    let mut salts: Vec<[u8; 32]> = Vec::new();
    for i in 0..500u32 {
        let mut salt: [u8; 32] = [0x91; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if V9Tx::prove(
            inputs.clone(),
            outputs.clone(),
            7,
            b"chain-A",
            &root,
            &salt,
            &entropy,
        )
        .is_ok()
        {
            salts.push(salt);
            if salts.len() == 21 {
                break;
            }
        }
    }
    assert_eq!(salts.len(), 21, "sampler suspect");
    let tx = V9Tx::prove(
        inputs.clone(),
        outputs.clone(),
        7,
        b"chain-A",
        &root,
        &salts[0],
        &entropy,
    )
    .expect("tx");
    println!("v9_tx proof_bytes={}", tx.proof.to_bytes().len());
    let spent = HashSet::new();
    tx.validate_consensus(b"chain-A", &root, &spent)
        .expect("warm validate");
    let mut tp: Vec<f64> = Vec::with_capacity(20);
    for salt in salts.iter().skip(1) {
        let t0 = Instant::now();
        std::hint::black_box(
            V9Tx::prove(
                inputs.clone(),
                outputs.clone(),
                7,
                b"chain-A",
                &root,
                salt,
                &entropy,
            )
            .expect("prove"),
        );
        tp.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tp);
    println!("v9_tx_prove: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=20)");
    let mut tv: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        tx.validate_consensus(b"chain-A", &root, &spent)
            .expect("validate");
        tv.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tv);
    println!("v9_tx_validate: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=200)");

    let mut tn: Vec<f64> = Vec::with_capacity(100);
    for i in 0..100u8 {
        let t0 = Instant::now();
        std::hint::black_box(
            build_note(100, &[i; 32], &[i.wrapping_add(1); 32], b"chain-A").expect("note"),
        );
        tn.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tn);
    println!("v9_note_build: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=100)");
}
