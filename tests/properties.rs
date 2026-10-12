// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! Property tests (Phase 2.4c): seeded-PRNG properties over the whole API.
//!
//! No external framework (zero-dependency): a splitmix64 stream drives
//! generated witnesses, salts, matrices, and mutations. Deterministic —
//! same seed, same cases, every run. Properties:
//! - completeness: random ternary + binary witnesses always roundtrip;
//! - soundness spot: random single-field mutations always reject;
//! - serialization: random valid proofs + random byte strings frame
//!   correctly (exact length parses, all else rejects).

#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

mod common;

use common::prove_bin_ctx_hedged_ok;
use common::prove_ctx_hedged_ok;
use sq_pq::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::{M_COLS, PROOF_BYTES, PROOF_VERSION, Q};
use sq_pq::proof::{Proof, CHAL_OFF, PACK_OFF};
use sq_pq::prover::{check_relation, check_relation_bin, sample_binary_for, sample_witness_for};
use sq_pq::ring::Poly;
use sq_pq::verifier::{verify_bin_ctx, verify_ctx};

/// Deployment-path context + entropy (fixed: deterministic tests).
const CTX: &[u8] = b"properties-ctx-v1";
const ENTROPY: [u8; 32] = [0xEC; 32];

const fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z: u64 = *s;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn seed32(s: &mut u64, tag: u8) -> [u8; 32] {
    let mut out: [u8; 32] = [tag; 32];
    for b in &mut out {
        *s = splitmix(s);
        *b ^= (*s & 0xFF) as u8;
    }
    out
}

/// Completeness: 60 random (matrix, ternary-witness) pairs roundtrip.
#[test]
fn prop_completeness_star() {
    let mut s: u64 = 0x00C0_FFEE;
    for i in 0..60u64 {
        let a: MatrixA = derive_matrix(&seed32(&mut s, 0xA1)).expect("matrix");
        let (w, y, t): ([Poly; M_COLS], Commitment, u32) =
            sample_witness_for(&a, &seed32(&mut s, 0xB2));
        assert!(
            check_relation(&a, &w, &y, t),
            "case {i}: sampled must satisfy"
        );
        let (p, _): (Proof, [u8; 32]) =
            prove_ctx_hedged_ok(&a, &w, &y, t, (i % 251) as u8, CTX, &ENTROPY);
        assert!(
            verify_ctx(&a, &y, t, &p, CTX).is_ok(),
            "case {i}: honest must verify"
        );
    }
}

/// Completeness: 60 random binary witnesses roundtrip under `R_bin`.
#[test]
fn prop_completeness_bin() {
    let mut s: u64 = 0xB17;
    for i in 0..60u64 {
        let a: MatrixA = derive_matrix(&seed32(&mut s, 0xA1)).expect("matrix");
        let (b, y): ([Poly; M_COLS], Commitment) = sample_binary_for(&a, &seed32(&mut s, 0xB2));
        assert!(
            check_relation_bin(&a, &b, &y),
            "case {i}: sampled must satisfy"
        );
        let (p, _): (Proof, [u8; 32]) =
            prove_bin_ctx_hedged_ok(&a, &b, &y, (i % 251) as u8, CTX, &ENTROPY);
        assert!(
            verify_bin_ctx(&a, &y, &p, CTX).is_ok(),
            "case {i}: honest must verify"
        );
    }
}

/// Soundness spot: 200 random single-field mutations of valid proofs reject.
#[test]
fn prop_mutation_rejects() {
    let mut s: u64 = 0x5EED;
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x77, CTX, &ENTROPY);
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    for i in 0..200 {
        let mut tmp: [u8; PROOF_BYTES] = raw;
        // Mutate exactly one of: version, digest byte, z byte, pack word, salt.
        // Offsets symbolic (v7 wire: 32 B digest, no t1 section, no tails).
        let region: u64 = splitmix(&mut s) % 5;
        let pos: usize = match region {
            0 => 0,
            1 => 1 + (splitmix(&mut s) % 32) as usize,
            2 => 1 + 32 + (splitmix(&mut s) % 1200) as usize,
            3 => 1 + PACK_OFF + (splitmix(&mut s) % 8) as usize,
            _ => 1 + CHAL_OFF + (splitmix(&mut s) % 32) as usize,
        };
        tmp[pos] ^= 1 << (splitmix(&mut s) % 8);
        let res: Result<(), Error> = Proof::from_bytes(&tmp)
            .map(|pp| verify_ctx(&a, &y, t, &pp, CTX))
            .and_then(|r| r);
        assert!(res.is_err(), "case {i}: mutant at {pos} accepted");
    }
}

/// Serialization: exact-length buffers parse iff the version matches;
/// every other length rejects. Random content (not just zeros).
#[test]
fn prop_framing() {
    let mut s: u64 = 0xFEE1;
    for _ in 0..50 {
        let len: usize = (splitmix(&mut s) % 8000) as usize;
        let mut raw: Vec<u8> = vec![0; len];
        for b in &mut raw {
            *b = (splitmix(&mut s) & 0xFF) as u8;
        }
        let res: bool = if len == PROOF_BYTES {
            let mut fixed: [u8; PROOF_BYTES] = [0; PROOF_BYTES];
            fixed.copy_from_slice(&raw);
            fixed[0] = PROOF_VERSION;
            Proof::from_slice(&fixed).is_ok()
        } else {
            Proof::from_slice(&raw).is_err()
        };
        assert!(res, "framing wrong for len {len}");
    }
    // Version sweep on random bodies.
    let mut body: [u8; PROOF_BYTES] = [0; PROOF_BYTES];
    for b in &mut body {
        *b = (splitmix(&mut s) & 0xFF) as u8;
    }
    for v in 0..=255u8 {
        body[0] = v;
        assert_eq!(
            Proof::from_bytes(&body).is_ok(),
            v == PROOF_VERSION,
            "version {v}"
        );
    }
}

/// Relation ground truth agrees with itself: sampled witnesses satisfy,
/// and flipping any single ternary coefficient to `2` breaks it.
#[test]
fn prop_relation_ground_truth() {
    let mut s: u64 = 0x7E57;
    for i in 0..40u64 {
        let a: MatrixA = derive_matrix(&seed32(&mut s, 0xA1)).expect("matrix");
        let (mut w, _, _): ([Poly; M_COLS], Commitment, u32) =
            sample_witness_for(&a, &seed32(&mut s, 0xB2));
        // Recompute y,t honestly, then break one coefficient.
        let y: Commitment = sq_pq::commit::commit(&a, &w);
        let t: u32 = sq_pq::prover::inner_prod(&w, &w);
        assert!(check_relation(&a, &w, &y, t), "case {i}: honest holds");
        let c: usize = usize::try_from(splitmix(&mut s) % M_COLS as u64).expect("small");
        let k: usize = (splitmix(&mut s) % 64) as usize;
        w[c][k] = 2;
        assert!(
            !check_relation(&a, &w, &y, t),
            "case {i}: β+1 must break relation"
        );
        // Q is prime (field assumption everything else relies on).
        assert_eq!(Q, 1_073_750_017);
    }
}
