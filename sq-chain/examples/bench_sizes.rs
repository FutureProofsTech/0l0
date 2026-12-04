// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Wire/type sizes, parser throughput, hash throughput.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::too_many_lines)]
use sq_pq::hash::{hash, xof_into};
use sq_pq::v9::mixed::{MixedProofIn as V9In, MixedProofOut as V9Out};
use sq_pq::v9::transfer::TransferProof;
use std::time::Instant;

fn main() {
    println!("size_of:");
    println!("  Poly={}", core::mem::size_of::<sq_pq::ring::Poly>());
    println!(
        "  v8 MatrixA={}",
        core::mem::size_of::<sq_pq::commit::MatrixA>()
    );
    println!("  v8 Proof={}", core::mem::size_of::<sq_pq::proof::Proof>());
    println!(
        "  v8 MixedProofIn={} MixedProofOut={}",
        core::mem::size_of::<sq_pq::mixed::MixedProofIn>(),
        core::mem::size_of::<sq_pq::mixed::MixedProofOut>()
    );
    println!(
        "  v9 MatrixA={}",
        core::mem::size_of::<sq_pq::v9::commit::MatrixA>()
    );
    println!(
        "  v9 MixedIn={} MixedOut={}",
        core::mem::size_of::<V9In>(),
        core::mem::size_of::<V9Out>()
    );
    println!(
        "  v9 WitnessIn={} WitnessOut={} StmtIn={} StmtOut={}",
        core::mem::size_of::<sq_pq::v9::mixed::WitnessIn>(),
        core::mem::size_of::<sq_pq::v9::mixed::WitnessOut>(),
        core::mem::size_of::<sq_pq::v9::mixed::StmtIn>(),
        core::mem::size_of::<sq_pq::v9::mixed::StmtOut>()
    );
    println!(
        "  v9 TransferProof={} V9Note={} V9TxInput={}",
        core::mem::size_of::<TransferProof>(),
        core::mem::size_of::<sq_chain::v9::V9Note>(),
        core::mem::size_of::<sq_chain::v9::V9TxInput>()
    );
    println!(
        "  v8 M_IN={} M_OUT={}",
        sq_pq::mixed::M_IN_BYTES,
        sq_pq::mixed::M_OUT_BYTES
    );
    println!(
        "  v9 mixed in={} out={}",
        sq_pq::v9::mixed::M_IN_BYTES,
        sq_pq::v9::mixed::M_OUT_BYTES
    );
    println!("  v9 transfer 1x1=69923 1x2=98819 2x2=139779 8x8=558915");

    // Parser throughput on exact-length zero buffers (reject/parse paths).
    let mut v8 = vec![0u8; sq_pq::params::PROOF_BYTES];
    v8[0] = 8;
    let mut v8m = vec![0u8; sq_pq::mixed::M_IN_BYTES];
    v8m[0] = sq_pq::mixed::MIXED_VERSION;
    let mut v9m = vec![0u8; sq_pq::v9::mixed::M_IN_BYTES];
    v9m[0] = 9;
    let mut v9t = vec![0u8; 69923];
    v9t[0] = 9;
    v9t[1] = 1;
    v9t[2] = 1;
    for (name, len, f) in [
        ("v8_proof_parse", v8.len(), 0u8),
        ("v8_mixed_in_parse", v8m.len(), 1),
        ("v9_mixed_in_parse", v9m.len(), 2),
        ("v9_transfer_parse", v9t.len(), 3),
    ] {
        let mut ts: Vec<f64> = Vec::with_capacity(1000);
        for _ in 0..1000 {
            let t0 = Instant::now();
            match f {
                0 => {
                    let mut a: [u8; 1265] = [0; 1265];
                    a.copy_from_slice(&v8);
                    let _ = sq_pq::proof::Proof::from_bytes(&a);
                }
                1 => {
                    let _ = sq_pq::mixed::MixedProofIn::from_slice(&v8m);
                }
                2 => {
                    let _ = V9In::from_slice(&v9m);
                }
                _ => {
                    let _ = TransferProof::from_slice(&v9t);
                }
            }
            ts.push(t0.elapsed().as_nanos() as f64);
        }
        ts.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
        println!("{name}: len={len} p50={:.0} ns", ts[ts.len() / 2]);
    }

    // Hash throughput.
    for len in [32usize, 1024, 4096, 65536, 1_048_576] {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let n = if len >= 1_048_576 { 200 } else { 2000 };
        let t0 = Instant::now();
        for _ in 0..n {
            std::hint::black_box(hash(&data));
        }
        let ns = t0.elapsed().as_nanos() as f64 / f64::from(n);
        let gbs = (len as f64) / ns;
        println!("hash/{len}: {ns:.0} ns {gbs:.2} GB/s");
    }
    // XOF 2048-byte squeeze.
    let seed: [u8; 32] = [0x5A; 32];
    let mut out = [0u8; 2048];
    let t0 = Instant::now();
    for _ in 0..2000 {
        let _ = xof_into(&seed, 0x42, &mut out);
        std::hint::black_box(&out);
    }
    let ns = t0.elapsed().as_nanos() as f64 / 2000.0;
    println!("xof/2048: {ns:.0} ns ({:.2} GB/s)", 2048.0 / ns);
}
