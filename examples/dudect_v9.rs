//! Dudect-style timing smoke test for the v9 output verifier.
//!
//! Two valid proofs are generated from different secret witnesses; the
//! verifier must not distinguish them. The test reports Welch's t and
//! exits nonzero when |t| exceeds the configured threshold.
//!
//! Run with: `cargo run --release --example dudect_v9 -- [samples]`

#![allow(clippy::cast_precision_loss)]

use std::hint::black_box;
use std::time::Instant;

use sq_pq::v9::commit::Commitment;
use sq_pq::v9::mixed::{
    derive_mats_out, prepare_out, prove_out_prepared, sample_out_for, verify_out_prepared,
    MixedProofOut, StmtOut, WitnessOut,
};
use sq_pq::v9::ring::NCOEFFS;

const CTX: &[u8] = b"v9-dudect";
const ENTROPY: [u8; 32] = [0xD0; 32];

fn make_proof(prep: &sq_pq::v9::mixed::PreparedOut, w: &WitnessOut, s: &StmtOut) -> MixedProofOut {
    for i in 0..500u32 {
        let mut salt: [u8; 32] = [0x71; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove_out_prepared(prep, w, s, &salt, CTX, &ENTROPY) {
            return p;
        }
    }
    panic!("no working salt")
}

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let na = a.len() as f64;
    let nb = b.len() as f64;
    let ma = a.iter().sum::<f64>() / na;
    let mb = b.iter().sum::<f64>() / nb;
    let va = a.iter().map(|x| (x - ma) * (x - ma)).sum::<f64>() / (na - 1.0);
    let vb = b.iter().map(|x| (x - mb) * (x - mb)).sum::<f64>() / (nb - 1.0);
    (ma - mb) / (va / na + vb / nb).sqrt()
}

fn main() {
    let samples: usize = std::env::args()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000);
    let mo = derive_mats_out(&[11; 32]).expect("mats");
    let prep = prepare_out(&mo);
    let recipient: Commitment = [[0; NCOEFFS]; 20];
    let (w0, s0) = sample_out_for(&mo, &recipient, &[0x21; 32]);
    let (w1, s1) = sample_out_for(&mo, &recipient, &[0x22; 32]);
    let p0 = make_proof(&prep, &w0, &s0);
    let p1 = make_proof(&prep, &w1, &s1);
    verify_out_prepared(&prep, &s0, &p0, CTX).expect("p0");
    verify_out_prepared(&prep, &s1, &p1, CTX).expect("p1");
    let mut a: Vec<f64> = Vec::with_capacity(samples);
    let mut b: Vec<f64> = Vec::with_capacity(samples);
    for i in 0..samples {
        let (stmt, proof) = if i % 2 == 0 { (&s0, &p0) } else { (&s1, &p1) };
        let t = Instant::now();
        let ok = verify_out_prepared(
            black_box(&prep),
            black_box(stmt),
            black_box(proof),
            black_box(CTX),
        )
        .is_ok();
        let elapsed = t.elapsed().as_nanos() as f64;
        black_box(ok);
        if i % 2 == 0 {
            a.push(elapsed);
        } else {
            b.push(elapsed);
        }
    }
    let t = welch_t(&a, &b);
    let ma = a.iter().sum::<f64>() / a.len() as f64;
    let mb = b.iter().sum::<f64>() / b.len() as f64;
    println!("dudect v9 output verify: n={samples} mean_a={ma:.0}ns mean_b={mb:.0}ns t={t:.3}");
    if t.abs() > 10.0 {
        eprintln!("dudect: |t| > 10");
        std::process::exit(1);
    }
}
