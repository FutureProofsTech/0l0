// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! In-tree deterministic prover fuzz (Phase 2.4a companion to the
//! `prove_roundtrip` libFuzzer target): 2000 structured witness/mutation
//! cases with the same contract — no panics; valid relation ⇒ prove and
//! verify succeed; broken relation ⇒ prove refuses (fail-closed).
//! Deterministic splitmix stream: fully reproducible in plain `cargo test`.

#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

use sq_pq::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::{M_COLS, N_ROWS, Q};
use sq_pq::prover::{check_relation, prove_ctx_hedged, sample_witness_for};
use sq_pq::ring::Poly;
use sq_pq::verifier::verify_ctx;

/// Deployment-path context + entropy (fixed: deterministic fuzz).
const CTX: &[u8] = b"prove-fuzz-ctx-v1";
const ENTROPY: [u8; 32] = [0xF9; 32];

const fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z: u64 = *s;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// 2000 structured prover cases across witness classes.
#[test]
fn prover_structured_fuzz() {
    let mut proven: u32 = 0;
    let mut refused: u32 = 0;
    let mut exhausted: u32 = 0;
    for i in 0..2000u64 {
        let mut s: u64 = 0xF127_0013 ^ (i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        if s == 0 {
            s = 0x1234_5678;
        }
        let mut seed32 = |tag: u8| {
            let mut out: [u8; 32] = [tag; 32];
            for b in &mut out {
                s = splitmix(&mut s);
                *b ^= (s & 0xFF) as u8;
            }
            out
        };
        let aseed: [u8; 32] = seed32(0xA1);
        let wseed: [u8; 32] = seed32(0xB2);
        let sseed: [u8; 32] = seed32(0xC3);
        let a: MatrixA = derive_matrix(&aseed).expect("matrix derives");
        let (mut w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &wseed);
        let mut ym: Commitment = y;
        match splitmix(&mut s) % 4 {
            1 => {
                let r: usize = usize::try_from(splitmix(&mut s) % N_ROWS as u64).expect("small");
                let k: usize = (splitmix(&mut s) % 64) as usize;
                ym[r][k] = (ym[r][k] + 1) % Q;
            }
            2 => {
                let c: usize = usize::try_from(splitmix(&mut s) % M_COLS as u64).expect("small");
                let k: usize = (splitmix(&mut s) % 64) as usize;
                w[c][k] = 2;
            }
            3 => {
                let c: usize = usize::try_from(splitmix(&mut s) % M_COLS as u64).expect("small");
                let k: usize = (splitmix(&mut s) % 64) as usize;
                w[c][k] = u32::try_from(splitmix(&mut s) % u64::from(Q)).expect("mod q");
            }
            _ => {}
        }
        match prove_ctx_hedged(&a, &w, &ym, t, &sseed, CTX, &ENTROPY) {
            Ok(p) => {
                assert!(
                    check_relation(&a, &w, &ym, t),
                    "case {i}: accepted unsatisfied relation"
                );
                assert!(
                    verify_ctx(&a, &ym, t, &p, CTX).is_ok(),
                    "case {i}: honest proof must verify"
                );
                proven += 1;
            }
            Err(Error::SamplingExhausted) => exhausted += 1,
            Err(Error::UnsatisfiedRelation) => refused += 1,
            Err(e) => panic!("case {i}: unexpected error {e:?}"),
        }
    }
    eprintln!("prove fuzz: proven {proven}/2000 refused {refused} exhausted {exhausted}");
    // Sanity: every class occurred (mutation actually exercises rejections).
    assert!(proven > 200, "too few honest proofs: {proven}");
    assert!(refused > 200, "mutations not refusing: {refused}");
}
