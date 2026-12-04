// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 MLWE engine integration: wire pins, mutation rejection, determinism.

#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

use sq_pq::params_v9::PROOF_BYTES_V9;
use sq_pq::v9::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::v9::proof::Proof;
use sq_pq::v9::prover::{prove, sample_witness_for};
use sq_pq::v9::ring::Poly;
use sq_pq::v9::verifier::verify;

const CTX: &[u8] = b"v9-engine-integration";
const ENTROPY: [u8; 32] = [0xA7; 32];

fn make(a: &MatrixA, w: &[Poly; 20], e: &[Poly; 20], y: &Commitment, t: u32) -> (Proof, [u8; 32]) {
    for i in 0..200u32 {
        let mut salt: [u8; 32] = [0x33; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove(a, w, e, y, t, &salt, CTX, &ENTROPY) {
            return (p, salt);
        }
    }
    panic!("no working salt in 200 tries");
}

#[test]
fn v9_roundtrip_wire_and_determinism() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, e, y, t) = sample_witness_for(&a, &[22; 32]);
    let (p, salt) = make(&a, &w, &e, &y, t);
    assert_eq!(p.to_bytes().len(), PROOF_BYTES_V9);
    assert_eq!(PROOF_BYTES_V9, 8065);
    verify(&a, &y, t, &p, CTX).expect("verifies");
    // Same (salt, entropy) replays byte-identically.
    let p2 = prove(&a, &w, &e, &y, t, &salt, CTX, &ENTROPY).expect("replay");
    assert_eq!(p.to_bytes(), p2.to_bytes());
    // Different entropy changes the masks.
    let p3 = {
        let mut made = None;
        for i in 0..200u32 {
            let mut s: [u8; 32] = [0x34; 32];
            s[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(x) = prove(&a, &w, &e, &y, t, &s, CTX, &[0xB7; 32]) {
                made = Some(x);
                break;
            }
        }
        made.expect("working salt")
    };
    assert_ne!(p.to_bytes(), p3.to_bytes());
    verify(&a, &y, t, &p3, CTX).expect("rotated entropy verifies");
}

#[test]
fn v9_mutations_and_statement_binding() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, e, y, t) = sample_witness_for(&a, &[22; 32]);
    let (p, _) = make(&a, &w, &e, &y, t);
    let raw = p.to_bytes();
    // Deterministic stride over every region (version byte excluded: it
    // fails at parse and is covered separately).
    let mut checked: u32 = 0;
    for i in 1..PROOF_BYTES_V9 {
        let idx = (i * 7919) % (PROOF_BYTES_V9 - 1) + 1;
        let mut tmp = raw;
        tmp[idx] ^= 1 << (i % 8);
        let res = Proof::from_bytes(&tmp).and_then(|pp| verify(&a, &y, t, &pp, CTX));
        assert!(res.is_err(), "mutant at {idx} accepted");
        checked += 1;
    }
    assert_eq!(checked as usize, PROOF_BYTES_V9 - 1);
    // Wrong statement rejects.
    let mut y2 = y;
    y2[0][0] ^= 1;
    assert!(verify(&a, &y2, t, &p, CTX).is_err());
    assert!(verify(&a, &y, t.wrapping_add(1) % sq_pq::params_v9::Q_V9, &p, CTX).is_err());
    assert!(verify(&a, &y, t, &p, b"another-ctx").is_err());
    // Noise beyond the v9 bound refuses at prove time.
    let mut e_bad = e;
    e_bad[0][0] = 6;
    assert!(prove(&a, &w, &e_bad, &y, t, &[1; 32], CTX, &ENTROPY).is_err());
}
